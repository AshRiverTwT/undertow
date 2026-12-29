//! A small company network and its ordinary working day: logons, browsing, file shares,
//! updates, chat, monitoring and the administrators' own tools.

use crate::apps::{self, Browser, CertSpec};
use crate::rng::Rng;
use crate::wire::{C, Capture, End, Host, MS, S, Say, after, say};
use std::net::IpAddr;
use undertow_engine::event::KrbType;
use undertow_engine::proto::{ntlm, rpc, smb};
use undertow_packet::Ts;
use undertow_packet::ts::SEC;

pub const REALM: &str = "CORP.EXAMPLE";
pub const DOMAIN: &str = "CORP";
pub const START: Ts = Ts(1_773_129_600 * SEC);
pub const GATEWAY_MAC: [u8; 6] = [0x02, 0, 0, 0, 0, 1];

pub fn home(ip: IpAddr) -> bool {
    matches!(ip, IpAddr::V4(v) if v.octets()[..2] == [10, 10])
}

pub const CONFIG: &str = r#"
home_net = ["10.10.0.0/16"]
domain_controllers = ["10.10.1.10", "10.10.1.11"]
trusted_scanners = ["10.10.1.60"]
"#;

/// Sites that the staff visit. Addresses are documentation and test ranges or invented.
const SITES: [&str; 24] = [
    "www.google.com",
    "outlook.office365.com",
    "login.microsoftonline.com",
    "www.bing.com",
    "github.com",
    "api.github.com",
    "www.wikipedia.org",
    "en.wikipedia.org",
    "slack.com",
    "app.slack.com",
    "www.youtube.com",
    "i.ytimg.com",
    "fonts.gstatic.com",
    "www.linkedin.com",
    "docs.google.com",
    "drive.google.com",
    "www.amazon.com",
    "news.ycombinator.com",
    "stackoverflow.com",
    "cdn.jsdelivr.net",
    "www.nytimes.com",
    "www.bbc.co.uk",
    "zoom.us",
    "salesforce.com",
];

const FIRST: [&str; 24] = [
    "ana", "ben", "carla", "dev", "elena", "farid", "grace", "hiro", "ines", "jonas", "kemal", "lena",
    "marco", "nadia", "omar", "priya", "quinn", "rosa", "sam", "tara", "umar", "vera", "wei", "yusuf",
];

pub struct Site {
    pub name: String,
    pub host: Host,
    pub cert: Vec<u8>,
}

pub struct Office {
    pub gateway: Host,
    pub dc: [Host; 2],
    pub fs: Host,
    pub intranet: Host,
    pub jump: Host,
    pub monitor: Host,
    pub scanner: Host,
    pub workstations: Vec<Host>,
    /// The account that normally uses each workstation.
    pub users: Vec<String>,
    /// Service accounts with a service principal name.
    pub services: Vec<String>,
    pub sites: Vec<Site>,
}

fn mac(n: u32) -> [u8; 6] {
    let b = n.to_be_bytes();
    [0x02, 0x1a, b[0], b[1], b[2], b[3]]
}

pub fn outside(name: &str, ip: [u8; 4], r: &mut Rng) -> Host {
    Host::new(name, ip, GATEWAY_MAC, 64 - r.range(6, 14) as u8, r.range(15, 90) * MS)
}

impl Office {
    pub fn new(r: &mut Rng, staff: usize) -> Self {
        let server = |name: &str, last: u8| {
            Host::new(name, [10, 10, 1, last], mac(u32::from(last)), 128, 300 * crate::wire::US)
        };
        let workstations = (0..staff)
            .map(|i| {
                let ip = [10, 10, 20 + (i / 200) as u8, 10 + (i % 200) as u8];
                Host::new(&format!("ws{:02}", i + 1), ip, mac(1000 + i as u32), 128, 500 * crate::wire::US)
            })
            .collect();
        let users =
            (0..staff).map(|i| format!("{}.{}", FIRST[i % FIRST.len()], i / FIRST.len() + 1)).collect();
        let sites = SITES
            .iter()
            .enumerate()
            .map(|(i, n)| {
                let host = outside(n, [198, 51, 100 + (i / 50) as u8, 10 + (i % 50) as u8 * 4], r);
                let wildcard = format!("*.{}", n.split_once('.').map_or(*n, |x| x.1));
                let cert = apps::certificate(
                    r,
                    &CertSpec {
                        subject: n,
                        org: "",
                        issuer: "Example TLS RSA CA 2024",
                        names: &[n, &wildcard],
                        not_before: Ts(START.0 - 60 * 86_400 * SEC),
                        not_after: Ts(START.0 + 300 * 86_400 * SEC),
                    },
                );
                Site { name: (*n).into(), host, cert }
            })
            .collect();
        Self {
            gateway: Host::new("gateway", [10, 10, 0, 1], GATEWAY_MAC, 64, 200 * crate::wire::US),
            dc: [server("dc1", 10), server("dc2", 11)],
            fs: server("fs1", 20),
            intranet: server("intranet", 30),
            jump: Host { ttl: 64, ..server("jump", 40) },
            monitor: server("monitor", 50),
            scanner: Host { ttl: 64, ..server("scanner", 60) },
            workstations,
            users,
            services: [
                "MSSQLSvc/sql1.corp.example:1433",
                "HTTP/intranet.corp.example",
                "MSSQLSvc/sql2.corp.example:1433",
                "exchangeAB/mail1.corp.example",
                "HOST/backup1.corp.example",
                "CIFS/fs1.corp.example",
                "HTTP/reports.corp.example",
                "TERMSRV/rds1.corp.example",
                "WSMAN/hv1.corp.example",
                "ldap/dc1.corp.example",
            ]
            .map(String::from)
            .to_vec(),
            sites,
        }
    }

    pub fn servers(&self) -> Vec<Host> {
        vec![
            self.dc[0].clone(),
            self.dc[1].clone(),
            self.fs.clone(),
            self.intranet.clone(),
            self.jump.clone(),
            self.monitor.clone(),
        ]
    }
}

/// The capture being written, with what is needed to add to it.
pub struct Lab {
    pub cap: Capture,
    pub r: Rng,
    pub net: Office,
    dns_id: u16,
}

pub fn at(t: Ts, secs: f64) -> Ts {
    Ts(t.0 + (secs.max(0.0) * SEC as f64) as u64)
}

impl Lab {
    pub fn new(seed: u64, staff: usize) -> Self {
        let mut r = Rng::new(seed);
        let net = Office::new(&mut r.fork("office"), staff);
        Self { cap: Capture::new(seed, GATEWAY_MAC, home), r, net, dns_id: 1 }
    }

    pub fn dns(&mut self, t: Ts, ws: &Host, name: &str, answer: Option<IpAddr>) -> Ts {
        self.dns_typed(
            t,
            ws,
            name,
            1,
            answer.map(|a| match a {
                IpAddr::V4(v) => (1, v.octets().to_vec()),
                IpAddr::V6(v) => (28, v.octets().to_vec()),
            }),
        )
    }

    /// A lookup through the domain controller. No answer means the name does not exist.
    pub fn dns_typed(
        &mut self,
        t: Ts,
        ws: &Host,
        name: &str,
        qtype: u16,
        answer: Option<(u16, Vec<u8>)>,
    ) -> Ts {
        self.dns_id = self.dns_id.wrapping_add(1);
        let id = self.dns_id;
        let port = self.cap.ephemeral();
        let q = apps::dns_query(id, name, qtype);
        let a = match answer {
            Some(a) => apps::dns_answer(id, name, qtype, 0, &[a]),
            None => apps::dns_answer(id, name, qtype, 3, &[]),
        };
        let dc = self.net.dc[0].clone();
        self.cap.udp(t, ws, port, &dc, 53, &q, Some(&a))
    }

    /// A visit to a web site over HTTPS. Returns when it ended.
    pub fn browse(&mut self, t: Ts, ws: &Host, site: usize, browser: Browser) -> Ts {
        let (name, host, cert) = {
            let s = &self.net.sites[site];
            (s.name.clone(), s.host.clone(), s.cert.clone())
        };
        let t = self.dns(t, ws, &name, Some(host.ip));
        let r = &mut self.r;
        let mut talk = vec![
            say(C, apps::client_hello(r, browser, Some(&name))),
            say(S, apps::server_flight(r, &cert, 0xc02f)),
            say(C, apps::tls_finish(r)),
            say(S, apps::tls_switch(r)),
        ];
        for _ in 0..r.range(1, 6) {
            let pause = (r.exp(2.0) * SEC as f64) as u64;
            talk.push(after(pause, C, {
                let n = r.range(300, 1500) as usize;
                apps::tls_data(r, n)
            }));
            talk.push(say(S, {
                let n = r.range(800, 60_000) as usize;
                apps::tls_data(r, n)
            }));
        }
        self.cap.tcp(at(t, 0.001), ws, &host, 443, talk, End::Fin)
    }

    pub fn tls_to(
        &mut self,
        t: Ts,
        ws: &Host,
        server: &Host,
        port: u16,
        hello: Vec<u8>,
        cert: &[u8],
        talk: Vec<Say>,
        end: End,
    ) -> Ts {
        let r = &mut self.r;
        let mut all = vec![
            say(C, hello),
            say(S, apps::server_flight(r, cert, 0xc030)),
            say(C, apps::tls_finish(r)),
            say(S, apps::tls_switch(r)),
        ];
        all.extend(talk);
        self.cap.tcp(t, ws, server, port, all, end)
    }

    pub fn http(
        &mut self,
        t: Ts,
        ws: &Host,
        server: &Host,
        host: &str,
        path: &str,
        agent: &str,
        ctype: &str,
        body: Vec<u8>,
    ) -> Ts {
        let req = apps::http_request("GET", host, path, agent, &[]);
        let resp = apps::http_response(200, ctype, &body);
        self.cap.tcp(t, ws, server, 80, vec![say(C, req), say(S, resp)], End::Fin)
    }

    /// Kerberos over TCP to a domain controller. Each message gets its own connection, as
    /// Windows does.
    pub fn krb(
        &mut self,
        t: Ts,
        ws: &Host,
        ask: undertow_engine::event::Kerberos,
        answer: undertow_engine::event::Kerberos,
    ) -> Ts {
        let dc = self.net.dc[0].clone();
        self.cap.tcp(
            t,
            ws,
            &dc,
            88,
            vec![say(C, apps::krb_tcp(&ask)), say(S, apps::krb_tcp(&answer))],
            End::Fin,
        )
    }

    /// The Kerberos exchange of a logon: first without proof, which the server refuses, then
    /// with it. A wrong password ends with an error.
    pub fn logon(&mut self, t: Ts, ws: &Host, user: &str, right: bool) -> Ts {
        let ask = apps::kerberos(KrbType::AsReq, REALM, user, &format!("krbtgt/{REALM}"));
        let mut need = apps::kerberos(KrbType::Error, REALM, user, &format!("krbtgt/{REALM}"));
        need.error = Some(25);
        let t = self.krb(t, ws, ask.clone(), need);
        let proof = undertow_engine::event::Kerberos { preauth: true, ..ask };
        let answer = if right {
            let mut a = apps::kerberos(KrbType::AsRep, REALM, user, &format!("krbtgt/{REALM}"));
            a.ticket_etype = Some(18);
            a
        } else {
            let mut e = apps::kerberos(KrbType::Error, REALM, user, &format!("krbtgt/{REALM}"));
            e.error = Some(24);
            e
        };
        self.krb(at(t, 0.01), ws, proof, answer)
    }

    pub fn ticket(&mut self, t: Ts, ws: &Host, user: &str, service: &str, etype: i64) -> Ts {
        let mut ask = apps::kerberos(KrbType::TgsReq, REALM, "", service);
        if etype == 23 {
            ask.etypes = vec![23];
        }
        let mut rep = apps::kerberos(KrbType::TgsRep, REALM, user, service);
        rep.ticket_etype = Some(etype);
        self.krb(t, ws, ask, rep)
    }

    /// An SMB session: logon, connect to a share, then the given operations.
    #[allow(clippy::too_many_arguments)]
    pub fn smb(
        &mut self,
        t: Ts,
        ws: &Host,
        server: &Host,
        user: &str,
        share: &str,
        ops: Vec<SmbStep>,
        logon_ok: bool,
    ) -> Ts {
        let mut k = Talk::default();
        k.ask(smb::build::session_setup(1, &ntlm::build_auth(DOMAIN, user, &ws.name.to_uppercase())));
        k.answer(smb::build::reply(1, 1, 0, if logon_ok { 0 } else { 0xc000_006d }));
        if logon_ok {
            k.ask(smb::build::tree_connect(2, &format!(r"\\{}\{share}", server.name)));
            k.answer(smb::build::reply(3, 2, 7, 0));
            let mut id = 3;
            let mut next = || {
                id += 1;
                id - 1
            };
            for op in ops {
                match op {
                    SmbStep::Read(f) => {
                        let i = next();
                        k.ask(smb::build::create(i, 7, &f, false));
                        k.answer(smb::build::reply(5, i, 7, 0));
                    }
                    SmbStep::Write(f, n) => {
                        let i = next();
                        k.ask(smb::build::create(i, 7, &f, true));
                        k.answer(smb::build::reply(5, i, 7, 0));
                        let i = next();
                        k.ask(smb::build::write(i, 7, &self.r.bytes(n)));
                        k.answer(smb::build::reply(9, i, 7, 0));
                    }
                    SmbStep::Rename(f, to) => {
                        let i = next();
                        k.ask(smb::build::create(i, 7, &f, true));
                        k.answer(smb::build::reply(5, i, 7, 0));
                        let i = next();
                        k.ask(smb::build::rename(i, 7, &to));
                        k.answer(smb::build::reply(17, i, 7, 0));
                    }
                    SmbStep::Pipe(pipe, iface, calls) => {
                        let i = next();
                        k.ask(smb::build::create(i, 7, pipe, true));
                        k.answer(smb::build::reply(5, i, 7, 0));
                        let i = next();
                        k.ask(smb::build::write(i, 7, &rpc::build_bind(iface)));
                        k.answer(smb::build::reply(9, i, 7, 0));
                        for (opnum, stub) in calls {
                            let i = next();
                            k.ask(smb::build::write(i, 7, &rpc::build_request(opnum, &stub)));
                            k.answer(smb::build::reply(9, i, 7, 0));
                        }
                    }
                    SmbStep::Wait(ms) => k.pause += ms * MS,
                }
            }
        }
        self.cap.tcp(t, ws, server, 445, k.v, End::Fin)
    }

    /// A remote procedure call straight over TCP, as to the dynamic ports of a domain controller.
    pub fn rpc_tcp(
        &mut self,
        t: Ts,
        ws: &Host,
        server: &Host,
        iface: &str,
        calls: Vec<(u16, Vec<u8>)>,
    ) -> Ts {
        let mut talk = vec![say(C, rpc::build_bind(iface)), say(S, bind_ack())];
        for (op, stub) in calls {
            talk.push(say(C, rpc::build_request(op, &stub)));
            let answer = match (iface, op) {
                // A server challenge; then a refused credential.
                ("netlogon", 4) => [self.r.bytes(8), vec![0; 4]].concat(),
                ("netlogon", 26) => [vec![0; 16], 0xc000_0022u32.to_le_bytes().to_vec()].concat(),
                // A context handle and success.
                _ => [vec![0; 4], self.r.bytes(16), vec![0; 4]].concat(),
            };
            talk.push(say(S, rpc_response(&answer)));
        }
        self.cap.tcp(t, ws, server, 49_667, talk, End::Fin)
    }
}

fn bind_ack() -> Vec<u8> {
    let mut b = vec![0xb8, 0x10, 0xb8, 0x10, 0x5a, 0x5a, 0, 0];
    // The secondary address, padded to four bytes, then one accepted context with NDR.
    b.extend([6, 0]);
    b.extend(b"49667\0");
    b.extend([0, 0, 0, 0]);
    b.extend([1, 0, 0, 0, 0, 0, 0, 0]);
    b.extend([
        4, 0x5d, 0x88, 0x8a, 0xeb, 0x1c, 0xc9, 0x11, 0x9f, 0xe8, 8, 0, 0x2b, 0x10, 0x48, 0x60, 2, 0, 0, 0,
    ]);
    let mut m = vec![5, 0, 12, 3, 0x10, 0, 0, 0];
    m.extend((16 + b.len() as u16).to_le_bytes());
    m.extend([0, 0, 1, 0, 0, 0]);
    m.extend(b);
    m
}

fn rpc_response(body: &[u8]) -> Vec<u8> {
    let mut m = vec![5, 0, 2, 3, 0x10, 0, 0, 0];
    m.extend((24 + body.len() as u16).to_le_bytes());
    m.extend([0, 0, 1, 0, 0, 0]);
    m.extend((body.len() as u32).to_le_bytes());
    m.extend([0, 0, 0, 0]);
    m.extend(body);
    m
}

#[derive(Default)]
struct Talk {
    v: Vec<Say>,
    pause: u64,
}

impl Talk {
    fn ask(&mut self, d: Vec<u8>) {
        self.v.push(after(std::mem::take(&mut self.pause), C, d));
    }
    fn answer(&mut self, d: Vec<u8>) {
        self.v.push(say(S, d));
    }
}

pub enum SmbStep {
    Read(String),
    Write(String, usize),
    Rename(String, String),
    /// A named pipe, an interface bound on it, and calls to that interface.
    Pipe(&'static str, &'static str, Vec<(u16, Vec<u8>)>),
    Wait(u64),
}

const DOCS: [&str; 10] =
    ["budget", "minutes", "roadmap", "contract", "invoice", "plan", "report", "notes", "slides", "draft"];
const ENDINGS: [&str; 5] = ["docx", "xlsx", "pptx", "pdf", "txt"];

/// The working day of one person, from `from` to `to`.
pub fn workday(lab: &mut Lab, i: usize, from: Ts, to: Ts) {
    let ws = lab.net.workstations[i].clone();
    let user = lab.net.users[i].clone();
    let mut r = lab.r.fork(&ws.name);
    let browser = if i.is_multiple_of(3) { Browser::Firefox } else { Browser::Chrome };
    let mut t = at(from, r.unit() * 1200.0);
    lab.cap.arp_request(t, &ws, lab.net.gateway.ip);
    lab.cap.arp_reply(at(t, 0.0005), GATEWAY_MAC, lab.net.gateway.ip, &ws);
    // Some people mistype their password once or twice.
    for _ in 0..[0, 0, 0, 0, 0, 0, 1, 1, 2][r.below(9) as usize] {
        t = at(lab.logon(t, &ws, &user, false), 3.0 + r.unit() * 5.0);
    }
    t = lab.logon(t, &ws, &user, true);
    for svc in ["cifs/fs1.corp.example", "ldap/dc1.corp.example"] {
        t = lab.ticket(at(t, 0.05), &ws, &user, svc, 18);
    }
    let chat = chat(lab, &ws, at(t, 5.0), to, &mut r);
    let _ = chat;
    while t < to {
        t = at(t, r.exp(75.0));
        if t >= to {
            break;
        }
        let pick = r.unit();
        if pick < 0.55 {
            let site = r.below(lab.net.sites.len() as u64) as usize;
            lab.browse(t, &ws, site, browser);
        } else if pick < 0.65 {
            let intranet = lab.net.intranet.clone();
            let page = {
                let n = r.range(2000, 30_000) as usize;
                apps::html(&mut r, n)
            };
            let path = format!("/wiki/{}", r.pick(&DOCS));
            lab.http(t, &ws, &intranet, "intranet.corp.example", &path, AGENT, "text/html", page);
        } else if pick < 0.82 {
            let fs = lab.net.fs.clone();
            let doc = format!(r"projects\{}-{}.{}", r.pick(&DOCS), r.below(40), r.pick(&ENDINGS));
            let mut ops = vec![SmbStep::Read(doc.clone())];
            if r.chance(0.4) {
                // Office saves to a temporary file and renames it over the original.
                let tmp = format!(r"projects\~WRL{:04}.tmp", r.below(10_000));
                ops.push(SmbStep::Write(tmp.clone(), r.range(5000, 60_000) as usize));
                ops.push(SmbStep::Rename(tmp, doc));
            }
            lab.smb(t, &ws, &fs, &user, "shared", ops, true);
        } else if pick < 0.87 {
            // Typos and stale bookmarks.
            let bad = *r.pick(&[
                "outlok.com",
                "gooogle.com",
                "wpad.corp.example",
                "printer3.corp.example",
                "intranet-old.corp.example",
                "teh-wiki.corp.example",
            ]);
            lab.dns(t, &ws, bad, None);
        } else if pick < 0.9 {
            let svc = r.pick(&lab.net.services).clone();
            lab.ticket(t, &ws, &user, &svc, 18);
        } else {
            let site = r.below(6) as usize;
            lab.browse(t, &ws, site, browser);
        }
    }
    // Updates come as programs, from sites with names.
    if r.chance(0.3) {
        let upd = outside("download.windowsupdate.com", [203, 0, 113, 80], &mut r);
        let t = at(from, 1800.0 + r.unit() * 3600.0);
        let t = lab.dns(t, &ws, "download.windowsupdate.com", Some(upd.ip));
        let prog = {
            let n = r.range(200_000, 900_000) as usize;
            apps::windows_program(&mut r, n)
        };
        let path = format!("/c/msdownload/update/software/kb{}.exe", r.range(5_000_000, 5_100_000));
        lab.http(
            t,
            &ws,
            &upd,
            "download.windowsupdate.com",
            &path,
            "Microsoft-Delivery-Optimization/10.0",
            "application/octet-stream",
            prog,
        );
    }
}

pub const AGENT: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

/// A chat client keeps one connection open and sends a heartbeat, every 30 seconds or when
/// a message comes in.
fn chat(lab: &mut Lab, ws: &Host, from: Ts, to: Ts, r: &mut Rng) -> Ts {
    let site = lab.net.sites.iter().position(|s| s.name == "app.slack.com").unwrap_or(0);
    let (name, host, cert) = {
        let s = &lab.net.sites[site];
        (s.name.clone(), s.host.clone(), s.cert.clone())
    };
    let hello = apps::client_hello(r, Browser::Chrome, Some(&name));
    let mut talk = Vec::new();
    let mut t = from;
    let mut last = from;
    while t < to {
        t = at(t, if r.chance(0.2) { r.unit() * 30.0 } else { 30.0 + r.unit() * 0.2 });
        let pause = t.0 - last.0;
        last = t;
        talk.push(after(pause, C, {
            let n = r.range(40, 90) as usize;
            apps::tls_data(r, n)
        }));
        talk.push(say(S, {
            let n = r.range(40, 400) as usize;
            apps::tls_data(r, n)
        }));
    }
    lab.tls_to(from, ws, &host, 443, hello, &cert, talk, End::Open)
}

/// Servers and administrators: monitoring, replication, backups and the scanner.
pub fn infrastructure(lab: &mut Lab, from: Ts, to: Ts) {
    let mut r = lab.r.fork("infrastructure");
    let monitor = lab.net.monitor.clone();
    let servers = lab.net.servers();
    // Pings with Windows' fill, every minute.
    let mut t = from;
    let mut seq = 0u16;
    while t < to {
        for s in &servers {
            if s.ip != monitor.ip {
                seq = seq.wrapping_add(1);
                lab.cap.ping(
                    at(t, r.unit() * 0.1),
                    &monitor,
                    s,
                    1,
                    seq,
                    b"abcdefghijklmnopqrstuvwabcdefghi",
                    true,
                );
            }
        }
        t = at(t, 60.0);
    }
    // The gateway answers for itself now and then.
    let mut t = from;
    while t < to {
        let ws = r.pick(&lab.net.workstations).clone();
        lab.cap.arp_request(t, &ws, lab.net.gateway.ip);
        lab.cap.arp_reply(at(t, 0.0004), GATEWAY_MAC, lab.net.gateway.ip, &ws);
        t = at(t, r.exp(20.0));
    }
    // The domain controllers replicate every quarter of an hour.
    let (dc1, dc2) = (lab.net.dc[0].clone(), lab.net.dc[1].clone());
    let mut t = at(from, 300.0);
    while t < to {
        lab.rpc_tcp(t, &dc2, &dc1, "drsuapi", vec![(0, r.bytes(60)), (3, r.bytes(200))]);
        t = at(t, 900.0 + r.unit() * 5.0);
    }
    // The vulnerability scanner checks every server, as it is allowed to.
    let scanner = lab.net.scanner.clone();
    let mut t = at(from, 3600.0);
    for s in &servers {
        for port in 1..=400u16 {
            if matches!(port, 22 | 53 | 80 | 88 | 135 | 389 | 445) {
                lab.cap.tcp(t, &scanner, s, port, vec![], End::Reset);
            } else {
                lab.cap.refused(t, &scanner, s, port);
            }
            t = at(t, 0.004);
        }
    }
    // The first administrator works on the jump host over SSH.
    let admin = lab.net.workstations[0].clone();
    let jump = lab.net.jump.clone();
    for k in 0..4 {
        let t = at(from, 1000.0 + 2400.0 * f64::from(k) + r.unit() * 600.0);
        let mut talk = vec![
            say(C, apps::ssh_banner("PuTTY_Release_0.81")),
            say(S, apps::ssh_banner("OpenSSH_9.6p1 Ubuntu-3ubuntu13")),
            say(C, apps::ssh_kexinit(&mut r, false)),
            say(S, apps::ssh_kexinit(&mut r, true)),
        ];
        for _ in 0..r.range(30, 120) {
            talk.push(after((r.exp(4.0) * SEC as f64) as u64, C, {
                let n = r.range(36, 100) as usize;
                r.bytes(n)
            }));
            talk.push(say(S, {
                let n = r.range(36, 2000) as usize;
                r.bytes(n)
            }));
        }
        lab.cap.tcp(t, &admin, &jump, 22, talk, End::Fin);
    }
    // ... and traces the route to a site that is slow, with packets that are meant to expire.
    let target = lab.net.sites[0].host.clone();
    let t = at(from, 5000.0);
    for hop in 1..=12u8 {
        for k in 0..3u16 {
            let probe = Host { ttl: hop, ..admin.clone() };
            let port = 33_434 + u16::from(hop - 1) * 3 + k;
            let sport = lab.cap.ephemeral();
            lab.cap.udp(
                at(t, f64::from(hop) * 0.05 + f64::from(k) * 0.01),
                &probe,
                sport,
                &target,
                port,
                &[0; 32],
                None,
            );
        }
    }
    // A colleague copies a whole folder to the file server: many new files, no renames.
    let ws = lab.net.workstations[1].clone();
    let user = lab.net.users[1].clone();
    let fs = lab.net.fs.clone();
    let ops = (0..150).map(|k| SmbStep::Write(format!(r"archive\2025\scan{k:03}.pdf"), 3000)).collect();
    lab.smb(at(from, 4200.0), &ws, &fs, &user, "shared", ops, true);
}
