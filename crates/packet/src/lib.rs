//! Everything between raw bytes on a wire (or in a capture file) and a typed packet.
//!
//! All input is treated as hostile. Parsing goes through [`cursor::Cursor`], which returns
//! `None` instead of panicking when a length field lies, and this crate contains no `unsafe`.
#![forbid(unsafe_code)]

pub mod capfile;
pub mod checksum;
pub mod craft;
pub mod cursor;
pub mod decode;
pub mod defrag;
pub mod ts;

pub use capfile::{CaptureReader, PcapWriter};
pub use decode::{ArpMeta, Decoded, L4, Malformed, Meta, TcpMeta, decode};
pub use ts::Ts;
