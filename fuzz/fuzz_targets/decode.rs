#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Some((&l, frame)) = data.split_first() {
        let link = [1, 113, 276, 0, 101, 104, 12, 228, 229][usize::from(l) % 9];
        let _ = undertow_packet::decode(link, frame);
    }
});
