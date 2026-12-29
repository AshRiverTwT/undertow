#![no_main]
use libfuzzer_sys::fuzz_target;
use undertow_packet::capfile::CaptureReader;

fuzz_target!(|data: &[u8]| {
    let Ok(mut r) = CaptureReader::new(data) else { return };
    let mut buf = Vec::new();
    for _ in 0..10_000 {
        buf.clear();
        match r.next_into(&mut buf) {
            Ok(Some(_)) => {}
            _ => break,
        }
    }
});
