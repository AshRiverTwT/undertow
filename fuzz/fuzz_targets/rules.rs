//! Rule text from strangers: community rule sets are large and not always well formed.
#![no_main]
use libfuzzer_sys::fuzz_target;
use undertow_engine::Config;
use undertow_engine::rules::RuleSet;

fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data).into_owned();
    let _ = RuleSet::load(&[("f.rules".into(), text)], &Config::default().rule_vars());
});
