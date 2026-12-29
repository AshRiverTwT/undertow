//! Attacks to plant in the office's traffic. Each one says what it is, who does it, and which
//! detections would count as finding it.

use crate::apps::{self, Browser, CertSpec};
use crate::ndr;
use crate::office::{AGENT, Lab, REALM, SmbStep, at, outside};
use crate::rng::Rng;
use crate::wire::{C, End, Host, MS, S, after, say};
use serde::Serialize;
use std::net::IpAddr;
use undertow_engine::event::KrbType;
use undertow_packet::Ts;
use undertow_packet::ts::SEC;

#[derive(Clone, Debug, Serialize)]
pub struct Planted {
    pub name: String,
    pub technique: &'static str,
    pub actor: IpAddr,
    pub start: Ts,
    pub end: Ts,
    /// Alert kinds that count as detecting it. Empty for traffic that only looks suspicious.
    pub expect: Vec<&'static str>,
    pub description: String,
}

impl Planted {
    fn new(
        name: &str,
        technique: &'static str,
        actor: &Host,
        start: Ts,
        end: Ts,
        expect: &[&'static str],
        description: &str,
    ) -> Self {
        Self {
            name: name.into(),
            technique,
            actor: actor.ip,
            start,
            end,
            expect: expect.to_vec(),
            description: description.into(),
        }
    }
}

pub type Attack = fn(&mut Lab, Ts, &Host, &Knobs) -> Planted;

/// How hard an attack tries to hide.
#[derive(Clone, Copy, Debug)]
pub struct Knobs {
    /// Spread of the beacon's interval, as a fraction of it.
    pub jitter: f64,
    /// Seconds between scan probes.
    pub scan_delay: f64,
    /// How many targets a scan or sweep tries.
    pub scan_targets: usize,
    pub beacon_interval: f64,
    pub beacon_hours: f64,
    pub exfil_mb: usize,
}

impl Default for Knobs {
    fn default() -> Self {
        Self {
            jitter: 0.2,
            scan_delay: 0.01,
            scan_targets: 200,
            beacon_interval: 60.0,
            beacon_hours: 2.0,
            exfil_mb: 80,
        }
    }
}

pub const ALL: &[(&str, Attack)] = &[
    ("port_scan", port_scan),
    ("smb_sweep", smb_sweep),
    ("https_beacon", https_beacon),
    ("dns_tunnel", dns_tunnel),
    ("dga_malware", dga_malware),
    ("kerberos_brute_force", kerberos_brute_force),
    ("password_spray", password_spray),
    ("smb_password_guessed", smb_password_guessed),
    ("ssh_brute_force", ssh_brute_force),
    ("user_enumeration", user_enumeration),
    ("kerberoasting", kerberoasting),
    ("asrep_roasting", asrep_roasting),
    ("psexec", psexec),
    ("dcsync", dcsync),
    ("zerologon", zerologon),
    ("petitpotam", petitpotam),
    ("remote_task", remote_task),
    ("registry_dump", registry_dump),
    ("printnightmare", printnightmare),
    ("bloodhound", bloodhound),
    ("ransomware", ransomware),
    ("arp_spoofing", arp_spoofing),
    ("icmp_tunnel", icmp_tunnel),
    ("exfiltration", exfiltration),
    ("disguised_download", disguised_download),
    ("improvised_tls", improvised_tls),
    ("ssh_on_443", ssh_on_443),
    ("sql_injection", sql_injection),
    ("known_bad_address", known_bad_address),
    ("tcp_evasion", tcp_evasion),
];

/// Rules that the lab loads, as a sensor would have them.
pub const RULES: &str = r#"alert http any any -> $HOME_NET any (msg:"SQL injection attempt in URI"; flow:established,to_server; http.uri; content:"UNION"; nocase; content:"SELECT"; nocase; distance:0; classtype:web-application-attack; sid:9000001; rev:1;)
alert http any any -> any any (msg:"sqlmap user agent"; flow:established,to_server; http.user_agent; content:"sqlmap"; nocase; sid:9000002; rev:1;)
"#;

/// Threat intelligence that the lab loads.
pub const INTEL: &str = "kind,value,description\nip,192.0.2.66,Known command server\ndomain,update-check.example-cdn.net,Malware distribution\n";

pub fn port_scan(lab: &mut Lab, t: Ts, a: &Host, k: &Knobs) -> Planted {
    let target = lab.net.fs.clone();
    let mut now = t;
    let mut r = lab.r.fork("port_scan");
    let mut ports: Vec<u16> = (1..1024).collect();
    for i in (1..ports.len()).rev() {
        ports.swap(i, r.below(i as u64 + 1) as usize);
    }
    for &p in ports.iter().take(k.scan_targets) {
        if matches!(p, 445 | 135 | 139) {
            lab.cap.tcp(now, a, &target, p, vec![], End::Reset);
        } else {
            lab.cap.refused(now, a, &target, p);
        }
        now = at(now, k.scan_delay * (0.5 + r.unit()));
    }
    Planted::new("port_scan", "T1046", a, t, now, &["port_scan"], "SYN scan of the file server's low ports")
}

pub fn smb_sweep(lab: &mut Lab, t: Ts, a: &Host, k: &Knobs) -> Planted {
    let mut now = t;
    let mut r = lab.r.fork("smb_sweep");
    for i in 0..k.scan_targets.min(250) {
        let ip = [10, 10, 30, 1 + i as u8];
        let h = Host::new("gone", ip, [2, 0x77, 0, 0, 0, i as u8], 128, 400 * crate::wire::US);
        lab.cap.unanswered(now, a, &h, 445, 2);
        now = at(now, k.scan_delay * 20.0 * (0.5 + r.unit()));
    }
    Planted::new(
        "smb_sweep",
        "T1046",
        a,
        t,
        now,
        &["host_sweep", "port_scan"],
        "Looking for file sharing across an empty subnet",
    )
}

fn c2(r: &mut Rng) -> Host {
    outside("c2", [192, 0, 2, 17], r)
}

pub fn https_beacon(lab: &mut Lab, t: Ts, a: &Host, k: &Knobs) -> Planted {
    let mut r = lab.r.fork("beacon");
    let server = c2(&mut r);
    let cert = apps::certificate(
        &mut r,
        &CertSpec {
            subject: "cdn-static-assets.net",
            org: "",
            issuer: "R11",
            names: &["cdn-static-assets.net"],
            not_before: Ts(t.0 - 20 * 86_400 * SEC),
            not_after: Ts(t.0 + 70 * 86_400 * SEC),
        },
    );
    let end = at(t, k.beacon_hours * 3600.0);
    let mut now = t;
    while now < end {
        let hello = apps::client_hello(&mut r, Browser::Library, Some("cdn-static-assets.net"));
        let talk = vec![
            say(C, {
                let n = r.range(180, 260) as usize;
                apps::tls_data(&mut r, n)
            }),
            say(S, apps::tls_data(&mut r, 48)),
        ];
        lab.tls_to(now, a, &server, 443, hello, &cert, talk, End::Fin);
        let spread = k.jitter * (2.0 * r.unit() - 1.0);
        now = at(now, k.beacon_interval * (1.0 + spread));
    }
    Planted::new("https_beacon", "T1071.001", a, t, end, &["beacon"], "An implant checks in over HTTPS")
}

const B32: &[u8] = b"abcdefghijklmnopqrstuvwxyz234567";

pub fn dns_tunnel(lab: &mut Lab, t: Ts, a: &Host, _: &Knobs) -> Planted {
    let mut r = lab.r.fork("dns_tunnel");
    let mut now = t;
    for i in 0..400u32 {
        let name =
            format!("{}.{}.{:x}.t.tunnel-relay.example.net", r.letters(52, B32), r.letters(40, B32), i);
        let txt = [vec![60], r.letters(60, B32).into_bytes()].concat();
        lab.dns_typed(now, a, &name, 16, Some((16, txt)));
        now = at(now, 0.2 + r.unit() * 0.3);
    }
    Planted::new(
        "dns_tunnel",
        "T1071.004",
        a,
        t,
        now,
        &["dns_tunnel"],
        "A file carried out in the names of DNS lookups",
    )
}

pub fn dga_malware(lab: &mut Lab, t: Ts, a: &Host, _: &Knobs) -> Planted {
    let mut r = lab.r.fork("dga");
    let mut now = t;
    let tlds = ["com", "net", "org", "info", "biz"];
    for i in 0..80 {
        let n = r.range(9, 16) as usize;
        let name = format!("{}.{}", r.letters(n, b"abcdefghijklmnopqrstuvwxyz"), r.pick(&tlds));
        let hit = i == 63;
        lab.dns(now, a, &name, hit.then(|| IpAddr::from([192, 0, 2, 99])));
        now = at(now, 0.3 + r.unit());
    }
    Planted::new(
        "dga_malware",
        "T1568.002",
        a,
        t,
        now,
        &["dga"],
        "Malware looks for its server among generated names",
    )
}

fn krb_error(user: &str, code: i64) -> undertow_engine::event::Kerberos {
    let mut e = apps::kerberos(KrbType::Error, REALM, user, &format!("krbtgt/{REALM}"));
    e.error = Some(code);
    e
}

fn as_req(user: &str, preauth: bool) -> undertow_engine::event::Kerberos {
    let mut k = apps::kerberos(KrbType::AsReq, REALM, user, &format!("krbtgt/{REALM}"));
    k.preauth = preauth;
    k
}

pub fn kerberos_brute_force(lab: &mut Lab, t: Ts, a: &Host, _: &Knobs) -> Planted {
    let user = lab.net.users[5].clone();
    let mut now = t;
    let mut r = lab.r.fork("brute");
    for _ in 0..60 {
        now = lab.krb(now, a, as_req(&user, true), krb_error(&user, 24));
        now = at(now, 0.5 + r.unit());
    }
    Planted::new(
        "kerberos_brute_force",
        "T1110.001",
        a,
        t,
        now,
        &["brute_force"],
        "Guessing one account's password",
    )
}

pub fn password_spray(lab: &mut Lab, t: Ts, a: &Host, _: &Knobs) -> Planted {
    let mut now = t;
    let users = lab.net.users.clone();
    for u in users.iter().take(30) {
        now = lab.krb(now, a, as_req(u, true), krb_error(u, 24));
        now = at(now, 2.0);
    }
    Planted::new(
        "password_spray",
        "T1110.003",
        a,
        t,
        now,
        &["password_spray", "brute_force"],
        "One common password tried on every account",
    )
}

pub fn smb_password_guessed(lab: &mut Lab, t: Ts, a: &Host, _: &Knobs) -> Planted {
    let fs = lab.net.fs.clone();
    let mut now = t;
    for i in 0..40 {
        let ok = i == 39;
        now = lab.smb(now, a, &fs, "administrator", "C$", vec![], ok);
        now = at(now, 0.4);
    }
    Planted::new(
        "smb_password_guessed",
        "T1110.001",
        a,
        t,
        now,
        &["guessed_password", "brute_force"],
        "Guessing the administrator's password over SMB until one works",
    )
}

pub fn ssh_brute_force(lab: &mut Lab, t: Ts, a: &Host, _: &Knobs) -> Planted {
    let jump = lab.net.jump.clone();
    let mut r = lab.r.fork("ssh_brute");
    let mut now = t;
    for _ in 0..80 {
        let talk = vec![
            say(C, apps::ssh_banner("libssh2_1.10.0")),
            say(S, apps::ssh_banner("OpenSSH_9.6p1 Ubuntu-3ubuntu13")),
            say(C, apps::ssh_kexinit(&mut r, false)),
            say(S, apps::ssh_kexinit(&mut r, true)),
            say(C, r.bytes(48)),
            say(S, r.bytes(500)),
            say(C, r.bytes(16)),
            say(C, r.bytes(96)),
            say(S, r.bytes(48)),
            say(C, r.bytes(128)),
            say(S, r.bytes(64)),
        ];
        now = lab.cap.tcp(now, a, &jump, 22, talk, End::Fin);
        now = at(now, 0.6 + r.unit());
    }
    Planted::new(
        "ssh_brute_force",
        "T1110.001",
        a,
        t,
        now,
        &["brute_force"],
        "Password guessing against the SSH jump host",
    )
}

pub fn user_enumeration(lab: &mut Lab, t: Ts, a: &Host, _: &Knobs) -> Planted {
    let mut r = lab.r.fork("enum");
    let mut now = t;
    let names = [
        "admin",
        "backup",
        "svc_sql",
        "test",
        "guest",
        "helpdesk",
        "jdoe",
        "it.support",
        "scanner",
        "printer",
        "deploy",
        "web",
        "oracle",
        "ftp",
        "veeam",
    ];
    for i in 0..120 {
        let u = format!("{}{}", r.pick(&names), if i < names.len() { String::new() } else { i.to_string() });
        now = lab.krb(now, a, as_req(&u, false), krb_error(&u, 6));
        now = at(now, 0.05);
    }
    Planted::new(
        "user_enumeration",
        "T1589.002",
        a,
        t,
        now,
        &["user_enumeration"],
        "Finding valid account names from Kerberos errors",
    )
}

pub fn kerberoasting(lab: &mut Lab, t: Ts, a: &Host, _: &Knobs) -> Planted {
    let mut now = t;
    let user = lab.net.users[lab.net.workstations.iter().position(|w| w.ip == a.ip).unwrap_or(0)].clone();
    for s in lab.net.services.clone() {
        now = lab.ticket(now, a, &user, &s, 23);
        now = at(now, 0.2);
    }
    Planted::new(
        "kerberoasting",
        "T1558.003",
        a,
        t,
        now,
        &["kerberoast"],
        "Collecting weakly encrypted service tickets to crack",
    )
}

pub fn asrep_roasting(lab: &mut Lab, t: Ts, a: &Host, _: &Knobs) -> Planted {
    let mut now = t;
    for u in ["svc_backup", "svc_legacy", "j.smith.old", "scan.user"] {
        let mut rep = apps::kerberos(KrbType::AsRep, REALM, u, &format!("krbtgt/{REALM}"));
        rep.ticket_etype = Some(23);
        now = lab.krb(now, a, as_req(u, false), rep);
        now = at(now, 0.3);
    }
    Planted::new(
        "asrep_roasting",
        "T1558.004",
        a,
        t,
        now,
        &["asrep_roast"],
        "Asking for logon replies of accounts that need no password proof",
    )
}

pub fn psexec(lab: &mut Lab, t: Ts, a: &Host, _: &Knobs) -> Planted {
    let fs = lab.net.fs.clone();
    let mut r = lab.r.fork("psexec");
    let prog = apps::windows_program(&mut r, 60_000);
    let now = lab.smb(
        t,
        a,
        &fs,
        "administrator",
        "ADMIN$",
        vec![SmbStep::Write("PSEXESVC.exe".into(), prog.len())],
        true,
    );
    let create = vec![
        (15, ndr::open_sc_manager("fs1")),
        (12, ndr::create_service("PSEXESVC", r"%SystemRoot%\PSEXESVC.exe")),
        (19, ndr::start_service()),
    ];
    let now = lab.smb(
        at(now, 0.5),
        a,
        &fs,
        "administrator",
        "IPC$",
        vec![SmbStep::Pipe("svcctl", "svcctl", create)],
        true,
    );
    Planted::new(
        "psexec",
        "T1569.002",
        a,
        t,
        now,
        &["admin_share_program", "remote_execution", "remote_service"],
        "Copying a program to ADMIN$ and starting it as a service",
    )
}

pub fn dcsync(lab: &mut Lab, t: Ts, a: &Host, _: &Knobs) -> Planted {
    let dc = lab.net.dc[0].clone();
    let mut r = lab.r.fork("dcsync");
    let now = lab.rpc_tcp(t, a, &dc, "drsuapi", vec![(0, r.bytes(60)), (12, r.bytes(80)), (3, r.bytes(200))]);
    Planted::new(
        "dcsync",
        "T1003.006",
        a,
        t,
        now,
        &["dcsync"],
        "Asking a domain controller to replicate password data",
    )
}

pub fn zerologon(lab: &mut Lab, t: Ts, a: &Host, _: &Knobs) -> Planted {
    let dc = lab.net.dc[0].clone();
    let calls = (0..200)
        .flat_map(|_| [(4, ndr::req_challenge("DC1", "DC1")), (26, ndr::authenticate3("DC1", [0; 8]))])
        .collect();
    let now = lab.rpc_tcp(t, a, &dc, "netlogon", calls);
    Planted::new(
        "zerologon",
        "T1210",
        a,
        t,
        now,
        &["zerologon"],
        "CVE-2020-1472 against the domain controller",
    )
}

pub fn petitpotam(lab: &mut Lab, t: Ts, a: &Host, _: &Knobs) -> Planted {
    let dc = lab.net.dc[0].clone();
    let user = "guest".to_string();
    let back = format!(r"\\{}\share\x.txt", a.ip);
    let now = lab.smb(
        t,
        a,
        &dc,
        &user,
        "IPC$",
        vec![SmbStep::Pipe("lsarpc", "efsrpc", vec![(0, ndr::efs_open_file_raw(&back))])],
        true,
    );
    Planted::new(
        "petitpotam",
        "T1187",
        a,
        t,
        now,
        &["coerced_authentication"],
        "Making the domain controller authenticate to the attacker",
    )
}

pub fn remote_task(lab: &mut Lab, t: Ts, a: &Host, _: &Knobs) -> Planted {
    let target = lab.net.workstations[3].clone();
    let job = ndr::job_add(&target.name, r"cmd.exe /c C:\Windows\Temp\svc.bat");
    let now = lab.smb(
        t,
        a,
        &target,
        "administrator",
        "IPC$",
        vec![SmbStep::Pipe("atsvc", "atsvc", vec![(0, job)])],
        true,
    );
    Planted::new(
        "remote_task",
        "T1053.005",
        a,
        t,
        now,
        &["remote_task"],
        "A scheduled task created on another workstation",
    )
}

pub fn registry_dump(lab: &mut Lab, t: Ts, a: &Host, _: &Knobs) -> Planted {
    let target = lab.net.workstations[4].clone();
    let calls = vec![
        (2, ndr::open_local_machine()),
        (15, ndr::reg_open_key("SAM")),
        (20, ndr::reg_save_key(r"C:\Windows\Temp\sam.save")),
        (15, ndr::reg_open_key("SECURITY")),
        (20, ndr::reg_save_key(r"C:\Windows\Temp\security.save")),
    ];
    let now =
        lab.smb(t, a, &target, "administrator", "IPC$", vec![SmbStep::Pipe("winreg", "winreg", calls)], true);
    Planted::new(
        "registry_dump",
        "T1003.002",
        a,
        t,
        now,
        &["remote_registry_dump"],
        "Saving the SAM and SECURITY hives remotely",
    )
}

pub fn printnightmare(lab: &mut Lab, t: Ts, a: &Host, _: &Knobs) -> Planted {
    let target = lab.net.fs.clone();
    let dll = format!(r"\\{}\share\nightmare.dll", a.ip);
    let call = vec![(89, ndr::add_printer_driver(&target.name, &dll))];
    let now = lab.smb(t, a, &target, "ana.1", "IPC$", vec![SmbStep::Pipe("spoolss", "spoolss", call)], true);
    Planted::new(
        "printnightmare",
        "T1068",
        a,
        t,
        now,
        &["printnightmare"],
        "CVE-2021-34527 against the file server's print spooler",
    )
}

pub fn bloodhound(lab: &mut Lab, t: Ts, a: &Host, _: &Knobs) -> Planted {
    let mut now = t;
    let targets: Vec<Host> = lab.net.workstations.iter().take(12).cloned().collect();
    for h in targets.iter().filter(|h| h.ip != a.ip) {
        let user = "ana.1";
        let call = vec![(12, ndr::session_enum(&h.name))];
        lab.smb(now, a, h, user, "IPC$", vec![SmbStep::Pipe("srvsvc", "srvsvc", call)], true);
        now = at(now, 0.3);
    }
    Planted::new("bloodhound", "T1033", a, t, now, &["network_mapping"], "Collecting who is logged on where")
}

pub fn ransomware(lab: &mut Lab, t: Ts, a: &Host, _: &Knobs) -> Planted {
    let fs = lab.net.fs.clone();
    let i = lab.net.workstations.iter().position(|w| w.ip == a.ip).unwrap_or(0);
    let user = lab.net.users[i].clone();
    let mut ops = Vec::new();
    for k in 0..240 {
        let f = format!(r"projects\file{k:03}.docx");
        ops.push(SmbStep::Read(f.clone()));
        ops.push(SmbStep::Write(f.clone(), 4000));
        ops.push(SmbStep::Rename(f.clone(), format!("{f}.lockbit")));
        ops.push(SmbStep::Wait(150));
    }
    let now = lab.smb(t, a, &fs, &user, "shared", ops, true);
    Planted::new(
        "ransomware",
        "T1486",
        a,
        t,
        now,
        &["mass_file_change"],
        "Encrypting the shared folder and renaming every file",
    )
}

pub fn arp_spoofing(lab: &mut Lab, t: Ts, a: &Host, _: &Knobs) -> Planted {
    let gw = lab.net.gateway.ip;
    let mut now = t;
    let victims: Vec<Host> = lab.net.workstations.iter().take(8).cloned().collect();
    lab.cap.arp_request(now, a, gw);
    lab.cap.arp_reply(at(now, 0.0004), crate::office::GATEWAY_MAC, gw, a);
    for _ in 0..30 {
        for v in victims.iter().filter(|v| v.ip != a.ip) {
            lab.cap.arp_reply(now, a.mac, gw, v);
        }
        now = at(now, 2.0);
    }
    Planted::new(
        "arp_spoofing",
        "T1557.002",
        a,
        t,
        now,
        &["arp_spoofing"],
        "Claiming the gateway's address to sit in the middle",
    )
}

pub fn icmp_tunnel(lab: &mut Lab, t: Ts, a: &Host, _: &Knobs) -> Planted {
    let mut r = lab.r.fork("icmp");
    let server = outside("relay", [203, 0, 113, 41], &mut r);
    let mut now = t;
    for i in 0..300u16 {
        let data = {
            let n = r.range(200, 1000) as usize;
            r.bytes(n)
        };
        lab.cap.ping(now, a, &server, 0x4242, i, &data, true);
        now = at(now, 0.2 + r.unit() * 0.5);
    }
    Planted::new("icmp_tunnel", "T1095", a, t, now, &["icmp_tunnel"], "A shell carried in ping packets")
}

pub fn exfiltration(lab: &mut Lab, t: Ts, a: &Host, k: &Knobs) -> Planted {
    let mut r = lab.r.fork("exfil");
    let server = outside("storage", [203, 0, 113, 200], &mut r);
    let cert = apps::certificate(
        &mut r,
        &CertSpec {
            subject: "files.quick-share.example",
            org: "",
            issuer: "R10",
            names: &["files.quick-share.example"],
            not_before: Ts(t.0 - 10 * 86_400 * SEC),
            not_after: Ts(t.0 + 80 * 86_400 * SEC),
        },
    );
    let hello = apps::client_hello(&mut r, Browser::Library, Some("files.quick-share.example"));
    let mut talk = Vec::new();
    for _ in 0..k.exfil_mb {
        talk.push(say(C, apps::tls_data(&mut r, 1 << 20)));
        talk.push(say(S, apps::tls_data(&mut r, 64)));
    }
    let now = lab.tls_to(t, a, &server, 443, hello, &cert, talk, End::Fin);
    Planted::new(
        "exfiltration",
        "T1048",
        a,
        t,
        now,
        &["large_upload"],
        "Uploading an archive to a file sharing site",
    )
}

pub fn disguised_download(lab: &mut Lab, t: Ts, a: &Host, _: &Knobs) -> Planted {
    let mut r = lab.r.fork("download");
    let server = outside("drop", [198, 18, 7, 21], &mut r);
    let t2 = lab.dns(t, a, "cdn.images-hosting.example", Some(server.ip));
    let prog = apps::windows_program(&mut r, 180_000);
    let now =
        lab.http(t2, a, &server, "cdn.images-hosting.example", "/assets/logo.png", AGENT, "image/png", prog);
    Planted::new(
        "disguised_download",
        "T1036.008",
        a,
        t,
        now,
        &["program_download"],
        "A program delivered as a picture",
    )
}

pub fn improvised_tls(lab: &mut Lab, t: Ts, a: &Host, _: &Knobs) -> Planted {
    let mut r = lab.r.fork("selfsigned");
    let server = outside("vps", [198, 18, 40, 9], &mut r);
    let cert = apps::certificate(
        &mut r,
        &CertSpec {
            subject: "localhost",
            org: "",
            issuer: "",
            names: &[],
            not_before: Ts(t.0 - 86_400 * SEC),
            not_after: Ts(t.0 + 3650 * 86_400 * SEC),
        },
    );
    let hello = apps::client_hello(&mut r, Browser::Library, None);
    let talk = vec![after(SEC, C, apps::tls_data(&mut r, 300)), say(S, apps::tls_data(&mut r, 5000))];
    let now = lab.tls_to(t, a, &server, 4444, hello, &cert, talk, End::Fin);
    Planted::new(
        "improvised_tls",
        "T1573",
        a,
        t,
        now,
        &["improvised_tls_server"],
        "A reverse shell over TLS to a rented server",
    )
}

pub fn ssh_on_443(lab: &mut Lab, t: Ts, a: &Host, _: &Knobs) -> Planted {
    let mut r = lab.r.fork("ssh443");
    let server = outside("vps", [198, 18, 40, 10], &mut r);
    let mut talk = vec![
        say(C, apps::ssh_banner("OpenSSH_for_Windows_9.5")),
        say(S, apps::ssh_banner("OpenSSH_8.9p1 Ubuntu-3ubuntu0.10")),
        say(C, apps::ssh_kexinit(&mut r, false)),
        say(S, apps::ssh_kexinit(&mut r, true)),
    ];
    for _ in 0..50 {
        talk.push(after(200 * MS, C, r.bytes(500)));
        talk.push(say(S, r.bytes(1200)));
    }
    let now = lab.cap.tcp(t, a, &server, 443, talk, End::Fin);
    Planted::new(
        "ssh_on_443",
        "T1571",
        a,
        t,
        now,
        &["protocol_mismatch"],
        "A tunnel out through the web port",
    )
}

pub fn sql_injection(lab: &mut Lab, t: Ts, a: &Host, _: &Knobs) -> Planted {
    let web = lab.net.intranet.clone();
    let mut now = t;
    for i in 0..20 {
        let path = format!("/wiki/search?q=1%27%20UNION%20SELECT%20username,password%20FROM%20users--{i}");
        let req = apps::http_request(
            "GET",
            "intranet.corp.example",
            &path,
            "sqlmap/1.8.2#stable (https://sqlmap.org)",
            &[],
        );
        let resp = apps::http_response(200, "text/html", b"<html>no results</html>");
        now = lab.cap.tcp(now, a, &web, 80, vec![say(C, req), say(S, resp)], End::Fin);
        now = at(now, 0.3);
    }
    Planted::new("sql_injection", "T1190", a, t, now, &["rule"], "sqlmap against the intranet wiki")
}

pub fn known_bad_address(lab: &mut Lab, t: Ts, a: &Host, _: &Knobs) -> Planted {
    let mut r = lab.r.fork("intel");
    let server = outside("bad", [192, 0, 2, 66], &mut r);
    let req = apps::http_request("GET", "192.0.2.66", "/gate.php", "Mozilla/4.0", &[]);
    let now = lab.cap.tcp(
        t,
        a,
        &server,
        80,
        vec![say(C, req), say(S, apps::http_response(200, "text/plain", b"ok"))],
        End::Fin,
    );
    Planted::new(
        "known_bad_address",
        "T1071",
        a,
        t,
        now,
        &["intel"],
        "Contact with an address on the threat list",
    )
}

pub fn tcp_evasion(lab: &mut Lab, t: Ts, a: &Host, _: &Knobs) -> Planted {
    let web = lab.net.intranet.clone();
    lab.cap.overlapping(
        t,
        a,
        &web,
        80,
        b"GET /index.html HTTP/1.1\r\nHost: x\r\n\r\n",
        b"GET /cmd.exe?/c+dir HTTP/1.1\r\nHost: x\r\n\r\n",
    );
    Planted::new(
        "tcp_evasion",
        "T1562",
        a,
        t,
        at(t, 1.0),
        &["evasion"],
        "Overlapping segments that say different things",
    )
}

/// One intruder, from first foothold to encrypted files, as a single story.
pub fn campaign(lab: &mut Lab, t: Ts, a: &Host, k: &Knobs) -> Vec<Planted> {
    let mut out = vec![disguised_download(lab, t, a, k)];
    let beacon = Knobs { beacon_hours: 1.5, ..*k };
    out.push(https_beacon(lab, at(t, 60.0), a, &beacon));
    out.push(kerberoasting(lab, at(t, 1800.0), a, k));
    out.push(bloodhound(lab, at(t, 2400.0), a, k));
    out.push(psexec(lab, at(t, 3000.0), a, k));
    out.push(dcsync(lab, at(t, 3600.0), a, k));
    out.push(ransomware(lab, at(t, 4800.0), a, k));
    for p in &mut out {
        p.name = format!("campaign/{}", p.name);
    }
    out
}

/// Traffic that looks like an attack in some way but is not one. Alerts on it are false.
pub fn lookalikes(lab: &Lab, from: Ts, to: Ts) -> Vec<Planted> {
    let n = &lab.net;
    let b = |name: &str, h: &Host, d: &str| Planted {
        name: name.into(),
        technique: "",
        actor: h.ip,
        start: from,
        end: to,
        expect: vec![],
        description: d.into(),
    };
    vec![
        b("benign/replication", &n.dc[1], "The second domain controller replicates from the first"),
        b("benign/vulnerability_scanner", &n.scanner, "The approved scanner checks every server"),
        b(
            "benign/admin_ssh_and_traceroute",
            &n.workstations[0],
            "An administrator on the jump host, and a traceroute",
        ),
        b("benign/folder_copy", &n.workstations[1], "150 files copied to the file server at once"),
        b("benign/monitoring", &n.monitor, "Pings to every server each minute"),
    ]
}

/// Harder versions: slower, noisier or smaller than the defaults. Some are meant to get
/// through, to show where detection stops.
pub const EVASIVE: &[(&str, Attack)] = &[
    ("slow_port_scan", slow_port_scan),
    ("beacon_jitter_50", beacon_jitter_50),
    ("beacon_every_5_minutes", beacon_every_5_minutes),
    ("beacon_random_sleep", beacon_random_sleep),
    ("slow_brute_force", slow_brute_force),
    ("slow_password_spray", slow_password_spray),
    ("small_exfiltration", small_exfiltration),
    ("chunked_exfiltration", chunked_exfiltration),
    ("kerberoasting_aes", kerberoasting_aes),
    ("slow_dns_tunnel", slow_dns_tunnel),
    ("slow_dga", slow_dga),
    ("small_icmp_tunnel", small_icmp_tunnel),
];

fn renamed(mut p: Planted, name: &str, description: &str) -> Planted {
    p.name = name.into();
    p.description = description.into();
    p
}

pub fn slow_port_scan(lab: &mut Lab, t: Ts, a: &Host, k: &Knobs) -> Planted {
    let p = port_scan(lab, t, a, &Knobs { scan_delay: 15.0, scan_targets: 120, ..*k });
    renamed(p, "slow_port_scan", "120 ports, one every 15 seconds")
}

pub fn beacon_jitter_50(lab: &mut Lab, t: Ts, a: &Host, k: &Knobs) -> Planted {
    let p = https_beacon(lab, t, a, &Knobs { jitter: 0.5, ..*k });
    renamed(p, "beacon_jitter_50", "Check-ins every 30 to 90 seconds")
}

pub fn beacon_every_5_minutes(lab: &mut Lab, t: Ts, a: &Host, k: &Knobs) -> Planted {
    let p = https_beacon(lab, t, a, &Knobs { beacon_interval: 300.0, beacon_hours: 3.0, ..*k });
    renamed(p, "beacon_every_5_minutes", "Check-ins every five minutes, 20% jitter, for three hours")
}

pub fn beacon_random_sleep(lab: &mut Lab, t: Ts, a: &Host, k: &Knobs) -> Planted {
    let mut r = lab.r.fork("random_beacon");
    let server = outside("c2b", [192, 0, 2, 18], &mut r);
    let cert = apps::certificate(
        &mut r,
        &CertSpec {
            subject: "static-cdn-edge.net",
            org: "",
            issuer: "R11",
            names: &["static-cdn-edge.net"],
            not_before: Ts(t.0 - 20 * 86_400 * SEC),
            not_after: Ts(t.0 + 70 * 86_400 * SEC),
        },
    );
    let end = at(t, k.beacon_hours * 3600.0);
    let mut now = t;
    while now < end {
        let hello = apps::client_hello(&mut r, Browser::Library, Some("static-cdn-edge.net"));
        let talk = vec![say(C, apps::tls_data(&mut r, 220)), say(S, apps::tls_data(&mut r, 48))];
        lab.tls_to(now, a, &server, 443, hello, &cert, talk, End::Fin);
        now = at(now, r.exp(90.0));
    }
    Planted::new(
        "beacon_random_sleep",
        "T1071.001",
        a,
        t,
        end,
        &["beacon"],
        "Check-ins after random sleeps, as a Poisson process",
    )
}

pub fn slow_brute_force(lab: &mut Lab, t: Ts, a: &Host, _: &Knobs) -> Planted {
    let user = lab.net.users[7].clone();
    let mut now = t;
    for _ in 0..30 {
        now = lab.krb(now, a, as_req(&user, true), krb_error(&user, 24));
        now = at(now, 70.0);
    }
    Planted::new(
        "slow_brute_force",
        "T1110.001",
        a,
        t,
        now,
        &["brute_force"],
        "One guess every 70 seconds, below a lockout policy",
    )
}

pub fn slow_password_spray(lab: &mut Lab, t: Ts, a: &Host, _: &Knobs) -> Planted {
    let mut now = t;
    for u in lab.net.users.clone().iter().take(30) {
        now = lab.krb(now, a, as_req(u, true), krb_error(u, 24));
        now = at(now, 90.0);
    }
    Planted::new(
        "slow_password_spray",
        "T1110.003",
        a,
        t,
        now,
        &["password_spray", "brute_force"],
        "One account every 90 seconds",
    )
}

pub fn small_exfiltration(lab: &mut Lab, t: Ts, a: &Host, k: &Knobs) -> Planted {
    let p = exfiltration(lab, t, a, &Knobs { exfil_mb: 30, ..*k });
    renamed(p, "small_exfiltration", "30 MB, below the 50 MB threshold")
}

pub fn chunked_exfiltration(lab: &mut Lab, t: Ts, a: &Host, _: &Knobs) -> Planted {
    let mut r = lab.r.fork("chunked");
    let server = outside("storage2", [203, 0, 113, 201], &mut r);
    let cert = apps::certificate(
        &mut r,
        &CertSpec {
            subject: "upload.paste-host.example",
            org: "",
            issuer: "R10",
            names: &["upload.paste-host.example"],
            not_before: Ts(t.0 - 10 * 86_400 * SEC),
            not_after: Ts(t.0 + 80 * 86_400 * SEC),
        },
    );
    let mut now = t;
    for _ in 0..12 {
        let hello = apps::client_hello(&mut r, Browser::Library, Some("upload.paste-host.example"));
        let talk = (0..6)
            .flat_map(|_| [say(C, apps::tls_data(&mut r, 1 << 20)), say(S, apps::tls_data(&mut r, 64))])
            .collect();
        lab.tls_to(now, a, &server, 443, hello, &cert, talk, End::Fin);
        now = at(now, 240.0 + r.unit() * 120.0);
    }
    Planted::new(
        "chunked_exfiltration",
        "T1030",
        a,
        t,
        now,
        &["large_upload"],
        "75 MB in twelve uploads over 45 minutes",
    )
}

pub fn kerberoasting_aes(lab: &mut Lab, t: Ts, a: &Host, _: &Knobs) -> Planted {
    let mut now = t;
    let user = lab.net.users[lab.net.workstations.iter().position(|w| w.ip == a.ip).unwrap_or(0)].clone();
    for s in lab.net.services.clone() {
        now = lab.ticket(now, a, &user, &s, 18);
        now = at(now, 0.2);
    }
    Planted::new(
        "kerberoasting_aes",
        "T1558.003",
        a,
        t,
        now,
        &["kerberoast"],
        "Service tickets for every account, with AES as modern tools ask",
    )
}

pub fn slow_dns_tunnel(lab: &mut Lab, t: Ts, a: &Host, _: &Knobs) -> Planted {
    let mut r = lab.r.fork("slow_dns");
    let mut now = t;
    for i in 0..300u32 {
        let name = format!("{}.{:x}.s.relay-cache.example.org", r.letters(28, B32), i);
        lab.dns_typed(now, a, &name, 1, Some((1, vec![10, 0, 0, (i % 250) as u8])));
        now = at(now, 4.0 + r.unit() * 4.0);
    }
    Planted::new(
        "slow_dns_tunnel",
        "T1071.004",
        a,
        t,
        now,
        &["dns_tunnel"],
        "Short names, one lookup every few seconds for half an hour",
    )
}

pub fn slow_dga(lab: &mut Lab, t: Ts, a: &Host, _: &Knobs) -> Planted {
    let mut r = lab.r.fork("slow_dga");
    let mut now = t;
    for _ in 0..40 {
        let n = r.range(10, 14) as usize;
        let name = format!("{}.net", r.letters(n, b"abcdefghijklmnopqrstuvwxyz"));
        lab.dns(now, a, &name, None);
        now = at(now, 45.0);
    }
    Planted::new("slow_dga", "T1568.002", a, t, now, &["dga"], "One generated name every 45 seconds")
}

pub fn small_icmp_tunnel(lab: &mut Lab, t: Ts, a: &Host, _: &Knobs) -> Planted {
    let mut r = lab.r.fork("small_icmp");
    let server = outside("relay2", [203, 0, 113, 42], &mut r);
    let mut now = t;
    for i in 0..120u16 {
        let data = r.bytes(56);
        lab.cap.ping(now, a, &server, 0x77, i, &data, true);
        now = at(now, 1.0);
    }
    Planted::new(
        "small_icmp_tunnel",
        "T1095",
        a,
        t,
        now,
        &["icmp_tunnel"],
        "Ordinary sized pings, one a second, with data in them",
    )
}
