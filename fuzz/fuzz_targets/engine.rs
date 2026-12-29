//! The whole engine, with the input cut into frames: decoding, reassembly, every protocol
//! parser, the rules and the detectors.
#![no_main]
use libfuzzer_sys::fuzz_target;
use undertow_engine::detect::Report;
use undertow_engine::rules::RuleSet;
use undertow_engine::{Config, Engine, Sink};
use undertow_packet::Ts;

struct Discard;
impl Sink for Discard {
    fn report(&mut self, _: Report) {}
}

const RULES: &str = r#"alert http any any -> any any (msg:"x"; http.uri; content:"/a"; pcre:"/a+b/i"; sid:1;)
alert tcp any any -> any any (msg:"y"; content:"|00 01|"; depth:10; byte_test:1,>,3,0; flowbits:set,z; sid:2;)
alert dns any any -> any any (msg:"z"; dns.query; content:"evil"; nocase; sid:3;)
"#;

fuzz_target!(|data: &[u8]| {
    let cfg = Config::default();
    let (rules, _) = RuleSet::load(&[("f.rules".into(), RULES.into())], &cfg.rule_vars());
    let mut e = Engine::new(cfg, rules, 1, Box::new(Discard));
    let mut rest = data;
    let mut t = 1_700_000_000_000_000_000u64;
    // Each frame: one byte of link type choice, two of length, then the frame.
    while rest.len() >= 3 {
        let link = [1, 113, 276, 0, 101, 104][usize::from(rest[0]) % 6];
        let len = usize::from(u16::from_be_bytes([rest[1], rest[2]])) % 2048;
        let end = (3 + len).min(rest.len());
        t += u64::from(rest[0]) * 1_000_000_000;
        e.push(Ts(t), link, &rest[3..end]);
        rest = &rest[end..];
    }
    e.finish();
});
