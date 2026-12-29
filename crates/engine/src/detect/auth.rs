//! Attacks on accounts: guessing passwords, trying one password on many accounts, and the
//! Kerberos tricks that hand out material for cracking offline.

use super::{Finding, Severity, Tactic, Tracked, sample};
use crate::config::Config;
use crate::event::{Body, Event, FlowKey, KrbType};
use crate::proto::krb::{RC4_HMAC, error};
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use undertow_packet::Ts;
use undertow_packet::ts::SEC;

const WINDOW: u64 = 600 * SEC;
/// Services for which one client may ask for weakly encrypted tickets before it looks like
/// collecting them.
const ROAST_SERVICES: usize = 3;
/// The same with strong encryption, which is slow to crack but still worth collecting.
const ROAST_ANY: usize = 8;
/// Guessing spread out to stay under lockout policies shows over a longer time.
const SLOW_WINDOW: u64 = 3600 * SEC;
const MAX_NAMES: usize = 2000;
/// Accounts one client asks to log on within BURST_WINDOW. People log on one at a time, and
/// even a terminal server sees them arrive over minutes; tools try a list at machine speed.
const BURST_ACCOUNTS: usize = 8;
const BURST_WINDOW: u64 = 10 * SEC;

#[derive(Default)]
struct Failures {
    times: Vec<Ts>,
    slow: Vec<Ts>,
    slow_reported: bool,
    /// Failures by account.
    users: BTreeMap<String, usize>,
    unknown: BTreeSet<String>,
}

#[derive(Default)]
struct Tickets {
    services: BTreeMap<String, Ts>,
    /// Services whose tickets came with strong encryption.
    strong: BTreeMap<String, Ts>,
    /// Accounts asked for without proof of knowing the password.
    bare: BTreeMap<String, Ts>,
    /// Accounts in logon requests over the last few seconds.
    burst: BTreeMap<String, Ts>,
    burst_reported: bool,
}

pub struct Auth {
    /// By source, server and protocol.
    failures: Tracked<(IpAddr, IpAddr, &'static str), Failures>,
    tickets: Tracked<IpAddr, Tickets>,
}

impl Default for Auth {
    fn default() -> Self {
        Self { failures: Tracked::new(50_000, 900), tickets: Tracked::new(20_000, 900) }
    }
}

impl Auth {
    pub fn event(&mut self, cfg: &Config, e: &Event, out: &mut Vec<Finding>) {
        let Some(f) = &e.flow else { return };
        match &e.body {
            Body::Ntlm(n) if !n.user.is_empty() => {
                let user = format!("{}\\{}", n.domain, n.user);
                match n.success {
                    Some(true) => self.success(cfg, e, f, "SMB", &user, out),
                    Some(false) => self.failure(cfg, e, f, "SMB", &user, out),
                    None => {}
                }
            }
            Body::Kerberos(k) => {
                // The client is the one on the far side of port 88.
                match (k.msg, k.error) {
                    (KrbType::Error, Some(error::PREAUTH_FAILED)) => {
                        self.failure(cfg, e, f, "Kerberos", &self.krb_name(f, &k.client), out);
                    }
                    (KrbType::Error, Some(error::PRINCIPAL_UNKNOWN)) => {
                        self.unknown(cfg, e, f, &self.krb_name(f, &k.client), out);
                    }
                    (KrbType::AsReq, _) => {
                        self.tickets.get(f.src, e.ts).bare.retain(|_, t| e.ts.since(*t) < WINDOW);
                        let t = self.tickets.get(f.src, e.ts);
                        t.burst.retain(|_, at| e.ts.since(*at) < BURST_WINDOW);
                        if !k.client.is_empty() && t.burst.len() < MAX_NAMES {
                            t.burst.insert(k.client.to_ascii_lowercase(), e.ts);
                        }
                        if t.burst.len() >= BURST_ACCOUNTS && !t.burst_reported {
                            t.burst_reported = true;
                            out.push(
                                Finding::new(
                                    "account_sweep",
                                    Severity::Medium,
                                    Tactic::CredentialAccess,
                                    "T1110.003",
                                    f.src,
                                )
                                .title(format!("{} tried to log on as {} accounts within seconds", f.src, t.burst.len()))
                                .detail(
                                    "Kerberos logons for many different accounts from one machine, faster than people \
                                     type. Kerbrute and similar tools do this to find valid names or to try one \
                                     password on all of them.",
                                )
                                .target(f.dst)
                                .flow(f)
                                .with("accounts", sample(t.burst.keys(), 8)),
                            );
                        }
                        if k.preauth {
                            t.bare.remove(&k.client);
                        } else if t.bare.len() < MAX_NAMES {
                            t.bare.insert(k.client.clone(), e.ts);
                        }
                    }
                    (KrbType::AsRep, _) => self.as_rep(cfg, e, f, &k.client, k.ticket_etype, out),
                    (KrbType::TgsRep, _) => self.tgs_rep(e, f, &k.service, &k.client, k.ticket_etype, out),
                    _ => {}
                }
            }
            Body::Http(h) if h.status == Some(401) => {
                if let Some(u) = &h.auth_user {
                    self.failure(cfg, e, f, "HTTP", u, out);
                }
            }
            Body::Http(h) if h.auth_user.is_some() && h.status.is_some_and(|s| s < 400) => {
                let u = h.auth_user.clone().unwrap_or_default();
                self.success(cfg, e, f, "HTTP", &u, out);
            }
            // SSH hides the outcome. But a refused logon ends quickly with little said, and nobody
            // makes many such connections by hand.
            Body::Flow(r) if r.closed && r.app == "ssh" && !r.midstream => {
                let short = r.end.since(r.start) < 40 * SEC;
                if short && (500..8000).contains(&r.total.payload[1]) {
                    self.failure(cfg, e, f, "SSH", "", out);
                }
            }
            _ => {}
        }
    }

    /// Error messages often leave out the client, so fall back on the latest request.
    fn krb_name(&self, f: &FlowKey, name: &str) -> String {
        if !name.is_empty() {
            return name.to_owned();
        }
        let t = self.tickets.peek(&f.src);
        t.and_then(|t| t.bare.iter().max_by_key(|x| x.1)).map(|x| x.0.clone()).unwrap_or_default()
    }

    fn failure(
        &mut self,
        cfg: &Config,
        e: &Event,
        f: &FlowKey,
        over: &'static str,
        user: &str,
        out: &mut Vec<Finding>,
    ) {
        let s = self.failures.get((f.src, f.dst, over), e.ts);
        s.times.retain(|t| e.ts.since(*t) < WINDOW);
        if s.times.is_empty() {
            s.users.clear();
        }
        s.slow.retain(|t| e.ts.since(*t) < SLOW_WINDOW);
        if s.times.len() < 100_000 {
            s.times.push(e.ts);
            s.slow.push(e.ts);
        }
        if s.users.len() < MAX_NAMES || s.users.contains_key(user) {
            *s.users.entry(user.to_owned()).or_default() += 1;
        }
        let (n, users) = (s.times.len(), s.users.len());
        let per_user = n as f64 / users as f64;
        if users >= cfg.detect.spray_accounts && per_user < 4.0 {
            if users == cfg.detect.spray_accounts || users % 50 == 0 {
                out.push(
                    Finding::new(
                        "password_spray",
                        Severity::High,
                        Tactic::CredentialAccess,
                        "T1110.003",
                        f.src,
                    )
                    .title(format!("{} is trying passwords on many accounts over {over}", f.src))
                    .detail(format!(
                        "{n} failed logons for {users} accounts within ten minutes. Few tries per account \
                             avoid lockouts, which is the point of this method."
                    ))
                    .key(over)
                    .target(f.dst)
                    .flow(f)
                    .with("accounts", sample(s.users.keys(), 8)),
                );
            }
        } else if n >= cfg.detect.brute_force_failures
            && (n == cfg.detect.brute_force_failures || n % 100 == 0)
        {
            let severity = if cfg.is_home(f.src) { Severity::High } else { Severity::Medium };
            let mut x = Finding::new("brute_force", severity, Tactic::CredentialAccess, "T1110.001", f.src)
                .title(format!("Password guessing against {} over {over}", f.dst))
                .detail(format!("{n} failed logons within ten minutes."))
                .key(over)
                .target(f.dst)
                .flow(f);
            if over == "SSH" {
                x.detail = format!(
                    "{n} short SSH sessions within ten minutes, each ending the way a refused logon does. \
                     The outcome itself is encrypted, so check the server's log."
                );
            } else {
                x = x.with("accounts", sample(s.users.keys(), 8));
            }
            s.slow_reported = true;
            out.push(x);
        } else if s.slow.len() >= 2 * cfg.detect.brute_force_failures && !s.slow_reported {
            s.slow_reported = true;
            let k = s.slow.len();
            out.push(
                Finding::new("brute_force", Severity::Medium, Tactic::CredentialAccess, "T1110.001", f.src)
                    .title(format!("Slow password guessing against {} over {over}", f.dst))
                    .detail(format!(
                        "{k} failed logons within an hour, but never many at once. Spacing the guesses out keeps \
                         them under lockout thresholds."
                    ))
                    .key(over)
                    .target(f.dst)
                    .flow(f)
                    .with("accounts", sample(s.users.keys(), 8)),
            );
        }
    }

    fn success(
        &mut self,
        cfg: &Config,
        e: &Event,
        f: &FlowKey,
        over: &'static str,
        user: &str,
        out: &mut Vec<Finding>,
    ) {
        let s = self.failures.get((f.src, f.dst, over), e.ts);
        s.times.retain(|t| e.ts.since(*t) < WINDOW);
        if s.times.len() < cfg.detect.brute_force_failures.min(cfg.detect.spray_accounts) {
            return;
        }
        // One finding per success, not for every request afterwards.
        let n = std::mem::take(&mut s.times).len();
        s.users.clear();
        out.push(
            Finding::new("guessed_password", Severity::Critical, Tactic::CredentialAccess, "T1110", f.src)
                .title(format!("Logon as {user} succeeded after many failures"))
                .detail(format!(
                    "{} failed {n} times against {} over {over}, then got in. Treat the account as taken over.",
                    f.src, f.dst
                ))
                .key(user)
                .target(f.dst)
                .flow(f)
                .with("account", user),
        );
    }

    fn unknown(&mut self, cfg: &Config, e: &Event, f: &FlowKey, user: &str, out: &mut Vec<Finding>) {
        let s = self.failures.get((f.src, f.dst, "Kerberos names"), e.ts);
        if s.unknown.len() >= MAX_NAMES || !s.unknown.insert(user.to_owned()) {
            return;
        }
        let n = s.unknown.len();
        if n == cfg.detect.spray_accounts || n.is_multiple_of(100) {
            out.push(
                Finding::new("user_enumeration", Severity::Medium, Tactic::Discovery, "T1087.002", f.src)
                    .title(format!("{} is guessing account names", f.src))
                    .detail(format!(
                        "The domain controller answered that {n} accounts do not exist. Kerberos tells anyone \
                         which names are valid, without a password."
                    ))
                    .target(f.dst)
                    .flow(f)
                    .with("names", sample(s.unknown.iter(), 8)),
            );
        }
    }

    fn as_rep(
        &mut self,
        cfg: &Config,
        e: &Event,
        f: &FlowKey,
        client: &str,
        etype: Option<i64>,
        out: &mut Vec<Finding>,
    ) {
        let t = self.tickets.get(f.src, e.ts);
        if t.bare.remove(client).is_none() {
            self.success(cfg, e, f, "Kerberos", client, out);
            return;
        }
        let severity = if etype == Some(RC4_HMAC) { Severity::High } else { Severity::Medium };
        out.push(
            Finding::new("asrep_roast", severity, Tactic::CredentialAccess, "T1558.004", f.src)
                .title(format!("Ticket for {client} issued without a password check"))
                .detail(
                    "This account does not require Kerberos pre-authentication, so anyone can get data encrypted \
                     with its password and guess that password offline.",
                )
                .key(client)
                .target(f.dst)
                .flow(f)
                .with("account", client)
                .with("ticket encryption", etype.unwrap_or(0)),
        );
    }

    fn tgs_rep(
        &mut self,
        e: &Event,
        f: &FlowKey,
        service: &str,
        client: &str,
        etype: Option<i64>,
        out: &mut Vec<Finding>,
    ) {
        // Computer accounts have long random passwords, which nobody can crack.
        if service.starts_with("krbtgt") || service.ends_with('$') {
            return;
        }
        let t = self.tickets.get(f.src, e.ts);
        t.services.retain(|_, t| e.ts.since(*t) < WINDOW);
        t.strong.retain(|_, t| e.ts.since(*t) < WINDOW);
        if etype != Some(RC4_HMAC) {
            if t.strong.len() >= MAX_NAMES || t.strong.insert(service.to_owned(), e.ts).is_some() {
                return;
            }
            if t.strong.len() == ROAST_ANY {
                out.push(
                    Finding::new(
                        "kerberoast",
                        Severity::Medium,
                        Tactic::CredentialAccess,
                        "T1558.003",
                        f.src,
                    )
                    .title(format!("{client} asked for tickets to many services at once"))
                    .detail(format!(
                        "Tickets for {ROAST_ANY} different services within ten minutes. People use a few \
                             services; tools that collect tickets to crack ask for all of them."
                    ))
                    .target(f.dst)
                    .flow(f)
                    .with("account", client)
                    .with("services", sample(t.strong.keys(), 8)),
                );
            }
            return;
        }
        if t.services.len() >= MAX_NAMES || t.services.insert(service.to_owned(), e.ts).is_some() {
            return;
        }
        let n = t.services.len();
        if n == ROAST_SERVICES || n.is_multiple_of(25) {
            out.push(
                Finding::new("kerberoast", Severity::High, Tactic::CredentialAccess, "T1558.003", f.src)
                    .title(format!("{client} is collecting crackable service tickets"))
                    .detail(format!(
                        "{n} service tickets with RC4 encryption within ten minutes. Such a ticket is encrypted \
                         with the service account's password, which can then be guessed offline."
                    ))
                    .target(f.dst)
                    .flow(f)
                    .with("account", client)
                    .with("services", sample(t.services.keys(), 8)),
            );
        }
    }
}
