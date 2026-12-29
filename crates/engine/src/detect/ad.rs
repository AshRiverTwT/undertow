//! Attacks on Windows networks, as seen in SMB and remote procedure calls.

use super::{Finding, Severity, Tactic, Tracked, sample};
use crate::config::Config;
use crate::event::{Body, Event, FlowKey, KrbType, Rpc, Smb, SmbOp};
use ahash::AHashSet;
use std::collections::BTreeSet;
use std::net::IpAddr;
use undertow_packet::Ts;
use undertow_packet::ts::SEC;

const PROGRAMS: [&str; 10] = [".exe", ".dll", ".sys", ".bat", ".cmd", ".ps1", ".vbs", ".scr", ".hta", ".msi"];
const DROP_MEMORY: u64 = 600 * SEC;
/// Hosts asked for their sessions or local groups before it counts as mapping the network.
const MAPPED_HOSTS: usize = 5;
/// Netlogon logons from one client to one server before it counts as guessing. A computer
/// needs one; Zerologon needs 256 on average.
const NETLOGON_TRIES: u32 = 20;
/// Endpoint mapper lookups from one client. Windows asks for an endpoint with ept_map;
/// listing them with ept_lookup is what rpcdump and scanners do.
const EPM_LOOKUPS: u32 = 20;

#[derive(Default)]
struct Files {
    changed: Vec<Ts>,
    renamed: usize,
    endings: BTreeSet<String>,
}

pub struct ActiveDirectory {
    /// Hosts that issued Kerberos tickets, so they must be domain controllers.
    controllers: AHashSet<IpAddr>,
    /// Programs written to an administrative share, by client and server.
    dropped: Tracked<(IpAddr, IpAddr), Option<(Ts, String)>>,
    files: Tracked<(IpAddr, IpAddr), Files>,
    mapped: Tracked<IpAddr, BTreeSet<IpAddr>>,
    netlogon: Tracked<(IpAddr, IpAddr), u32>,
    lookups: Tracked<IpAddr, u32>,
}

impl Default for ActiveDirectory {
    fn default() -> Self {
        Self {
            controllers: AHashSet::new(),
            dropped: Tracked::new(20_000, 900),
            files: Tracked::new(20_000, 300),
            mapped: Tracked::new(20_000, 1800),
            netlogon: Tracked::new(20_000, 600),
            lookups: Tracked::new(20_000, 600),
        }
    }
}

fn is_admin_share(path: &str) -> bool {
    let share = path.rsplit('\\').next().unwrap_or("").to_ascii_uppercase();
    share == "ADMIN$" || (share.len() == 2 && share.ends_with('$'))
}

impl ActiveDirectory {
    pub fn event(&mut self, cfg: &Config, e: &Event, out: &mut Vec<Finding>) {
        let Some(f) = &e.flow else { return };
        match &e.body {
            Body::Kerberos(k) if matches!(k.msg, KrbType::AsRep | KrbType::TgsRep) => {
                if self.controllers.len() < 1000 {
                    self.controllers.insert(f.dst);
                }
            }
            Body::Smb(s) => self.smb(cfg, e, f, s, out),
            Body::Rpc(r) => self.rpc(cfg, e, f, r, out),
            _ => {}
        }
    }

    fn is_controller(&self, cfg: &Config, ip: IpAddr) -> bool {
        self.controllers.contains(&ip) || cfg.domain_controllers.iter().any(|n| n.contains(ip))
    }

    fn smb(&mut self, cfg: &Config, e: &Event, f: &FlowKey, s: &Smb, out: &mut Vec<Finding>) {
        if s.status.is_some_and(|c| c != 0) {
            return;
        }
        let lower = s.path.to_ascii_lowercase();
        if s.op == SmbOp::Create
            && s.write
            && is_admin_share(&s.share)
            && PROGRAMS.iter().any(|p| lower.ends_with(p))
        {
            *self.dropped.get((f.src, f.dst), e.ts) = Some((e.ts, s.path.clone()));
            out.push(
                Finding::new(
                    "admin_share_program",
                    Severity::High,
                    Tactic::LateralMovement,
                    "T1021.002",
                    f.src,
                )
                .title(format!("Program copied to an administrative share on {}", f.dst))
                .detail(
                    "Writing there needs administrator rights on the target. Remote execution tools place \
                         their program this way before starting it.",
                )
                .key(&s.path)
                .target(f.dst)
                .flow(f)
                .with("share", &s.share)
                .with("file", &s.path),
            );
        }
        let changes = match s.op {
            SmbOp::Rename | SmbOp::Delete => true,
            SmbOp::Create => s.write && lower.contains('.'),
            SmbOp::TreeConnect => false,
        };
        if !changes {
            return;
        }
        let w = self.files.get((f.src, f.dst), e.ts);
        w.changed.retain(|t| e.ts.since(*t) < 60 * SEC);
        if w.changed.is_empty() {
            *w = Files::default();
        }
        w.changed.push(e.ts);
        if s.op == SmbOp::Rename {
            w.renamed += 1;
            if let Some((_, x)) = lower.rsplit_once('.')
                && w.endings.len() < 50
            {
                w.endings.insert(x.to_owned());
            }
        }
        let n = cfg.detect.ransomware_files;
        // Copying a folder changes many files too, but does not rename them all to one new ending.
        if w.renamed >= n / 2
            && w.changed.len() >= n
            && w.endings.len() <= 3
            && w.changed.len().is_multiple_of(n)
        {
            out.push(
                Finding::new("mass_file_change", Severity::Critical, Tactic::Impact, "T1486", f.src)
                    .title(format!("Files on {} are being renamed in bulk", f.dst))
                    .detail(format!(
                        "{} changes within a minute, {} of them renames to the same few endings. This is what \
                         ransomware does to a file share. Isolate the client now.",
                        w.changed.len(),
                        w.renamed
                    ))
                    .target(f.dst)
                    .flow(f)
                    .with("new endings", sample(w.endings.iter(), 3))
                    .with("share", &s.share),
            );
        }
    }

    fn rpc(&mut self, cfg: &Config, e: &Event, f: &FlowKey, r: &Rpc, out: &mut Vec<Finding>) {
        use Severity::{Critical, High, Medium};
        let mut add = |kind, sev, tactic, tech: &str, title: String, detail: &str| {
            out.push(
                Finding::new(kind, sev, tactic, tech, f.src)
                    .title(title)
                    .detail(detail)
                    .target(f.dst)
                    .flow(f)
                    .with("call", format!("{} {} ({})", r.name, r.operation, r.opnum)),
            );
        };
        let to = f.dst;
        match r.operation {
            "DsGetNCChanges" if !self.is_controller(cfg, f.src) => add(
                "dcsync",
                Critical,
                Tactic::CredentialAccess,
                "T1003.006",
                format!("{} copied password data from domain controller {to}", f.src),
                "Only domain controllers replicate the directory. This host is not known to be one. An attacker \
                 who does this gets the password hashes of every account.",
            ),
            "CreateServiceW" | "CreateServiceA" | "CreateServiceWOW64A" | "CreateServiceWOW64W" => {
                let drop = self.dropped.get((f.src, f.dst), e.ts).clone();
                match drop.filter(|(t, _)| e.ts.since(*t) < DROP_MEMORY) {
                    Some((_, file)) => add(
                        "remote_execution",
                        Critical,
                        Tactic::LateralMovement,
                        "T1569.002",
                        format!("{} ran a program on {to}", f.src),
                        &format!(
                            "It copied {file} to an administrative share and then created a service there. That is \
                             how PsExec and its imitations run commands on another machine."
                        ),
                    ),
                    None => add(
                        "remote_service",
                        High,
                        Tactic::LateralMovement,
                        "T1569.002",
                        format!("{} created a service on {to}", f.src),
                        "A service created over the network runs with full rights on the target. Management \
                         software does this too, so check who was logged on.",
                    ),
                }
            }
            "SchRpcRegisterTask" | "NetrJobAdd" => add(
                "remote_task",
                High,
                Tactic::LateralMovement,
                "T1053.005",
                format!("{} created a scheduled task on {to}", f.src),
                "A task created over the network runs a command on the target, often with full rights.",
            ),
            "ExecMethod" => add(
                "wmi_execution",
                Medium,
                Tactic::Execution,
                "T1047",
                format!("{} called a WMI method on {to}", f.src),
                "WMI can start programs on another machine without writing a file there.",
            ),
            "BaseRegSaveKey" => add(
                "remote_registry_dump",
                Critical,
                Tactic::CredentialAccess,
                "T1003.002",
                format!("{} saved registry hives on {to}", f.src),
                "Credential dumping tools save the SAM and SECURITY hives this way to extract password hashes.",
            ),
            "RpcAddPrinterDriverEx" | "RpcAsyncAddPrinterDriver" => add(
                "printnightmare",
                High,
                Tactic::PrivilegeEscalation,
                "T1068",
                format!("{} installed a printer driver on {to}", f.src),
                "Unpatched print spoolers run any driver they are given, with full rights (CVE-2021-34527).",
            ),
            "EfsRpcOpenFileRaw"
            | "EfsRpcEncryptFileSrv"
            | "EfsRpcDecryptFileSrv"
            | "NetrDfsAddStdRoot"
            | "NetrDfsRemoveStdRoot"
            | "RpcRemoteFindFirstPrinterChangeNotificationEx" => add(
                "coerced_authentication",
                High,
                Tactic::CredentialAccess,
                "T1187",
                format!("{} is making {to} log on elsewhere", f.src),
                "This call makes a server connect to an address of the caller's choice with its own computer \
                 account (PetitPotam, PrinterBug, DFSCoerce). The logon is then relayed or cracked.",
            ),
            "NetrServerAuthenticate2" | "NetrServerAuthenticate3" if r.zero_credential => add(
                "zerologon",
                Critical,
                Tactic::PrivilegeEscalation,
                "T1210",
                format!("Zerologon attack on domain controller {to}"),
                "The logon used a credential of all zeros, which no real client computes. An unpatched domain \
                 controller accepts one in 256 of these and lets the caller reset its password (CVE-2020-1472).",
            ),
            // Sealed calls hide the credential, but not how many there are.
            "NetrServerAuthenticate2" | "NetrServerAuthenticate3" => {
                let n = self.netlogon.get((f.src, f.dst), e.ts);
                *n += 1;
                if *n == NETLOGON_TRIES {
                    add(
                        "zerologon",
                        Critical,
                        Tactic::PrivilegeEscalation,
                        "T1210",
                        format!("Zerologon attack on domain controller {to}"),
                        &format!(
                            "{NETLOGON_TRIES} Netlogon logons within minutes. A computer logs on once; Zerologon \
                             repeats until one in 256 succeeds and then resets the controller's password \
                             (CVE-2020-1472)."
                        ),
                    );
                }
            }
            "ElfrClearELFW" | "EvtRpcClearLog" => add(
                "log_cleared",
                High,
                Tactic::DefenseEvasion,
                "T1070.001",
                format!("{} cleared an event log on {to}", f.src),
                "Clearing a log over the network removes the record of what was done there. Administrators \
                 rarely do it, intruders often do.",
            ),
            "LsarRetrievePrivateData" => add(
                "lsa_secret_read",
                High,
                Tactic::CredentialAccess,
                "T1003.004",
                format!("{} read an LSA secret from {to}", f.src),
                "LSA secrets hold service passwords and, on a domain controller, the key that decrypts every \
                 user's DPAPI data. Mimikatz reads them this way (lsadump::secrets, lsadump::backupkeys).",
            ),
            "ept_lookup" => {
                let n = self.lookups.get(f.src, e.ts);
                *n += 1;
                if *n == EPM_LOOKUPS {
                    add(
                        "rpc_enumeration",
                        Medium,
                        Tactic::Discovery,
                        "T1046",
                        format!("{} is listing the RPC services of {to}", f.src),
                        "Many endpoint mapper lookups in a row. Windows asks for one service at a time; rpcdump \
                         and scanners list them all to find something to attack.",
                    );
                }
            }
            "NetrSessionEnum" | "NetrWkstaUserEnum" | "SamrGetMembersInAlias" => {
                let m = self.mapped.get(f.src, e.ts);
                if m.insert(to) && m.len() == MAPPED_HOSTS {
                    let hosts = sample(m.iter(), 6);
                    add(
                        "network_mapping",
                        Medium,
                        Tactic::Discovery,
                        "T1033",
                        format!("{} is asking many hosts who is logged on", f.src),
                        &format!(
                            "It asked {hosts} for sessions or local administrators. BloodHound collects this to \
                             find a path to a domain administrator."
                        ),
                    );
                }
            }
            _ => {}
        }
    }
}
