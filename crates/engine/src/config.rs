use crate::detect::Intel;
use crate::rules::expr::Net;
use crate::stream::Policy;
use serde::Deserialize;
use std::collections::HashMap;
use std::net::IpAddr;

/// Settings, read from a TOML file. Every field has a default.
#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    /// The networks being protected.
    pub home_net: Vec<Net>,
    /// Hosts whose job makes them look suspicious, such as vulnerability scanners. Behavioural
    /// detectors ignore what these do. Rules still apply.
    pub trusted_scanners: Vec<Net>,
    /// Domain controllers, which replicate the directory with each other legitimately.
    pub domain_controllers: Vec<Net>,
    /// Variables for rule files, such as `HTTP_PORTS`.
    pub vars: HashMap<String, String>,
    pub checksums: Checksums,
    /// Follow TCP connections whose start was not captured. A sensor that starts late, or sees
    /// only one direction, needs this. Suricata's default is not to.
    pub midstream: bool,
    /// Bytes of each HTTP body kept for rules. Suricata's default is 100 KB.
    pub http_request_body_limit: usize,
    pub http_response_body_limit: usize,
    /// How overlapping TCP segments are resolved, by receiving host. The first match counts.
    pub overlap: Vec<Overlap>,
    pub max_flows: usize,
    /// Threat intelligence. Loaded separately, not from the settings file.
    #[serde(skip)]
    pub indicators: Intel,
    pub detect: Detect,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Checksums {
    /// Drop packets with a wrong checksum, unless so many are wrong that the network card must
    /// be filling them in after the capture point.
    Auto,
    Verify,
    Ignore,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Overlap {
    pub net: Net,
    pub policy: Policy,
}

/// Limits for the behavioural detectors.
#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Detect {
    /// Distinct ports on one host, or hosts on one port, that make a scan by themselves.
    pub scan_targets: usize,
    pub beacon_min_score: f64,
    pub beacon_min_contacts: usize,
    /// Over a few minutes, every web page that polls its server looks regular.
    pub beacon_min_minutes: f64,
    /// Failed logons from one source within ten minutes.
    pub brute_force_failures: usize,
    /// Accounts tried from one source within ten minutes.
    pub spray_accounts: usize,
    pub exfil_min_mb: f64,
    /// Bytes of data hidden in DNS names under one domain.
    pub dns_tunnel_bytes: usize,
    pub icmp_tunnel_bytes: usize,
    /// Files renamed or overwritten through SMB by one client within a minute.
    pub ransomware_files: usize,
}

impl Default for Detect {
    fn default() -> Self {
        Self {
            scan_targets: 25,
            beacon_min_score: 0.75,
            beacon_min_contacts: 12,
            beacon_min_minutes: 30.0,
            brute_force_failures: 10,
            spray_accounts: 8,
            exfil_min_mb: 50.0,
            dns_tunnel_bytes: 3000,
            icmp_tunnel_bytes: 4000,
            ransomware_files: 60,
        }
    }
}

impl Default for Config {
    fn default() -> Self {
        let nets = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7", "fe80::/10"];
        Self {
            home_net: nets.iter().map(|n| n.parse().expect("valid network")).collect(),
            trusted_scanners: Vec::new(),
            domain_controllers: Vec::new(),
            vars: HashMap::new(),
            checksums: Checksums::Auto,
            midstream: true,
            http_request_body_limit: 100 * 1024,
            http_response_body_limit: 100 * 1024,
            overlap: Vec::new(),
            max_flows: 500_000,
            indicators: Intel::default(),
            detect: Detect::default(),
        }
    }
}

impl Config {
    pub fn from_toml(text: &str) -> Result<Self, String> {
        toml::from_str(text).map_err(|e| e.to_string())
    }
    pub fn is_home(&self, ip: IpAddr) -> bool {
        self.home_net.iter().any(|n| n.contains(ip))
    }
    pub fn overlap_policy(&self, ip: IpAddr) -> Policy {
        self.overlap.iter().find(|o| o.net.contains(ip)).map_or(Policy::default(), |o| o.policy)
    }

    /// Rule variables: Suricata's usual set, with the file's own values on top.
    pub fn rule_vars(&self) -> HashMap<String, String> {
        let home = format!("[{}]", self.home_net.iter().map(Net::to_string).collect::<Vec<_>>().join(","));
        let mut v: HashMap<String, String> = [
            ("EXTERNAL_NET", "!$HOME_NET"),
            ("HTTP_PORTS", "80"),
            ("SHELLCODE_PORTS", "!80"),
            ("ORACLE_PORTS", "1521"),
            ("SSH_PORTS", "22"),
            ("DNP3_PORTS", "20000"),
            ("MODBUS_PORTS", "502"),
            ("FILE_DATA_PORTS", "[$HTTP_PORTS,110,143]"),
            ("FTP_PORTS", "21"),
            ("GENEVE_PORTS", "6081"),
            ("VXLAN_PORTS", "4789"),
            ("TEREDO_PORTS", "3544"),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .collect();
        for s in ["HTTP", "SMTP", "SQL", "DNS", "TELNET", "DC", "DNP3", "MODBUS", "ENIP"] {
            v.insert(format!("{s}_SERVERS"), "$HOME_NET".into());
            v.insert(format!("{s}_SERVER"), "$HOME_NET".into());
            v.insert(format!("{s}_CLIENT"), "$HOME_NET".into());
        }
        v.insert("AIM_SERVERS".into(), "$EXTERNAL_NET".into());
        v.insert("HOME_NET".into(), home);
        v.extend(self.vars.clone());
        v
    }
}
