//! Live capture from a network interface with a TPACKET_V3 ring: the kernel fills blocks of
//! packets in memory shared with us, and we hand each block back when done, with no copy and
//! no system call per packet.
//!
//! This is the only module with unsafe code. Every block of it says why it holds.
//!
//! Elsewhere `Ring::open` refuses with a message, and capture files can still be replayed.

#[cfg(target_os = "linux")]
#[path = "capture_linux.rs"]
mod linux;
#[cfg(target_os = "linux")]
pub use linux::Ring;

#[derive(Clone, Debug)]
pub struct RingOptions {
    /// Bytes per block. A power of two, a multiple of the page size.
    pub block_size: u32,
    pub blocks: u32,
    /// A block is handed over when full or after this many milliseconds.
    pub timeout_ms: u32,
    pub promiscuous: bool,
    /// Sockets with the same group share the interface's traffic, split by flow.
    pub fanout: Option<u16>,
}

impl Default for RingOptions {
    fn default() -> Self {
        Self { block_size: 1 << 22, blocks: 64, timeout_ms: 100, promiscuous: true, fanout: None }
    }
}

#[cfg(not(target_os = "linux"))]
pub struct Ring;

#[cfg(not(target_os = "linux"))]
impl Ring {
    pub fn open(_interface: &str, _o: &RingOptions) -> std::io::Result<Self> {
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "live capture needs Linux; replay a capture file with --replay instead",
        ))
    }
    pub fn next_block(
        &mut self,
        _wait_ms: i32,
        _f: impl FnMut(undertow_packet::Ts, &[u8]),
    ) -> std::io::Result<usize> {
        Ok(0)
    }
    pub fn stats(&self) -> std::io::Result<(u64, u64)> {
        Ok((0, 0))
    }
}
