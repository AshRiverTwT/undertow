use undertow_lab::score::score;
use undertow_lab::{Options, analyze, build};

fn small(only: &[&str]) -> Options {
    Options {
        staff: 40,
        hours: 3.0,
        only: only.iter().map(|s| (*s).to_owned()).collect(),
        ..Options::default()
    }
}

#[test]
fn finds_every_planted_attack_without_false_alerts() {
    let o = small(&[
        "port_scan",
        "dns_tunnel",
        "dga_malware",
        "kerberos_brute_force",
        "kerberoasting",
        "psexec",
        "dcsync",
        "zerologon",
        "ransomware",
        "arp_spoofing",
        "disguised_download",
        "sql_injection",
        "known_bad_address",
        "slow_brute_force",
        "kerberoasting_aes",
    ]);
    let s = build(&o);
    let sc = score(&s.planted, &analyze(&s.packets, 2));
    let missed: Vec<_> = sc.attacks.iter().filter(|a| !a.detected).map(|a| a.name.clone()).collect();
    assert!(missed.is_empty(), "missed {missed:?}");
    assert!(sc.false_alerts.is_empty(), "false alerts {:?}", sc.false_alerts);
}

#[test]
fn the_same_seed_gives_the_same_traffic() {
    let o = Options { staff: 40, hours: 1.0, quiet: true, ..Options::default() };
    let (a, b) = (build(&o), build(&o));
    assert_eq!(a.packets.len(), b.packets.len());
    assert!(a.packets == b.packets);
    let c = build(&Options { seed: 2, ..o });
    assert!(a.packets != c.packets);
}

#[test]
fn results_do_not_depend_on_the_number_of_threads() {
    let s = build(&small(&["port_scan", "psexec", "dns_tunnel"]));
    let one = analyze(&s.packets, 1);
    let many = analyze(&s.packets, 4);
    let key = |r: &undertow_lab::Run| r.alerts.iter().map(|a| (a.kind, a.actor, a.first)).collect::<Vec<_>>();
    assert_eq!(key(&one), key(&many));
}
