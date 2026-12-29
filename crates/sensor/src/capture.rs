//! Live capture from a network interface with a TPACKET_V3 ring: the kernel fills blocks of
//! packets in memory shared with us, and we hand each block back when done, with no copy and
//! no system call per packet.
//!
//! This is the only module with unsafe code. Every block of it says why it holds.

use std::ffi::CString;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::atomic::{Ordering, fence};
use undertow_packet::Ts;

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

pub struct Ring {
    fd: OwnedFd,
    map: *mut u8,
    len: usize,
    block_size: usize,
    blocks: usize,
    next: usize,
}

// SAFETY: the ring is only touched through &mut self; the memory map belongs to the ring and
// moves with it.
unsafe impl Send for Ring {}

fn check(r: libc::c_int) -> io::Result<libc::c_int> {
    if r < 0 { Err(io::Error::last_os_error()) } else { Ok(r) }
}

fn set<T>(fd: &OwnedFd, level: libc::c_int, name: libc::c_int, v: &T) -> io::Result<()> {
    // SAFETY: v points to a live T, and the length passed is its size.
    let r = unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            level,
            name,
            (v as *const T).cast(),
            size_of::<T>() as libc::socklen_t,
        )
    };
    check(r).map(|_| ())
}

const ETH_P_ALL: u16 = 0x0003;

impl Ring {
    pub fn open(interface: &str, o: &RingOptions) -> io::Result<Self> {
        let name = CString::new(interface).map_err(|_| io::Error::other("bad interface name"))?;
        // SAFETY: name is a valid C string.
        let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
        if index == 0 {
            return Err(io::Error::other(format!("no interface called {interface}")));
        }
        // SAFETY: plain system call; the result is checked before use.
        let raw =
            check(unsafe { libc::socket(libc::AF_PACKET, libc::SOCK_RAW, i32::from(ETH_P_ALL.to_be())) })?;
        // SAFETY: raw is a new descriptor that nothing else owns.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        set(
            &fd,
            libc::SOL_PACKET,
            libc::PACKET_VERSION,
            &(libc::tpacket_versions::TPACKET_V3 as libc::c_int),
        )?;
        let frame = 2048u32;
        let req = libc::tpacket_req3 {
            tp_block_size: o.block_size,
            tp_block_nr: o.blocks,
            tp_frame_size: frame,
            tp_frame_nr: o.block_size / frame * o.blocks,
            tp_retire_blk_tov: o.timeout_ms,
            tp_sizeof_priv: 0,
            tp_feature_req_word: 0,
        };
        set(&fd, libc::SOL_PACKET, libc::PACKET_RX_RING, &req)?;
        let len = o.block_size as usize * o.blocks as usize;
        // SAFETY: maps the ring that the kernel just set up for this socket.
        let map = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                fd.as_raw_fd(),
                0,
            )
        };
        if map == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        let ring = Self {
            fd,
            map: map.cast(),
            len,
            block_size: o.block_size as usize,
            blocks: o.blocks as usize,
            next: 0,
        };
        // SAFETY: sockaddr_ll is plain data, for which zero is a valid value.
        let mut addr: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
        addr.sll_family = libc::AF_PACKET as u16;
        addr.sll_protocol = ETH_P_ALL.to_be();
        addr.sll_ifindex = index as i32;
        // SAFETY: addr is a valid sockaddr_ll of the length given.
        check(unsafe {
            libc::bind(
                ring.fd.as_raw_fd(),
                (&addr as *const libc::sockaddr_ll).cast(),
                size_of::<libc::sockaddr_ll>() as libc::socklen_t,
            )
        })?;
        if o.promiscuous {
            let m = libc::packet_mreq {
                mr_ifindex: index as i32,
                mr_type: libc::PACKET_MR_PROMISC as u16,
                mr_alen: 0,
                mr_address: [0; 8],
            };
            set(&ring.fd, libc::SOL_PACKET, libc::PACKET_ADD_MEMBERSHIP, &m)?;
        }
        if let Some(group) = o.fanout {
            let v = u32::from(group) | (libc::PACKET_FANOUT_HASH << 16);
            set(&ring.fd, libc::SOL_PACKET, libc::PACKET_FANOUT, &v)?;
        }
        Ok(ring)
    }

    fn block(&self, i: usize) -> *mut libc::tpacket_block_desc {
        // SAFETY: i < blocks, so the offset stays inside the mapping.
        unsafe { self.map.add(i * self.block_size).cast() }
    }

    /// Waits up to `wait_ms` for a block, then passes each of its packets to `f`. Returns how
    /// many there were.
    pub fn next_block(&mut self, wait_ms: i32, mut f: impl FnMut(Ts, &[u8])) -> io::Result<usize> {
        let b = self.block(self.next);
        // SAFETY: b points to a block header inside the mapping. The kernel writes it until it
        // sets TP_STATUS_USER, which is read with a volatile load and then fenced.
        let status = unsafe { std::ptr::addr_of!((*b).hdr.bh1.block_status).read_volatile() };
        if status & libc::TP_STATUS_USER == 0 {
            let mut p =
                libc::pollfd { fd: self.fd.as_raw_fd(), events: libc::POLLIN | libc::POLLERR, revents: 0 };
            // SAFETY: p is one valid pollfd.
            let r = unsafe { libc::poll(&mut p, 1, wait_ms) };
            if r < 0 {
                let e = io::Error::last_os_error();
                return if e.kind() == io::ErrorKind::Interrupted { Ok(0) } else { Err(e) };
            }
            return Ok(0);
        }
        fence(Ordering::Acquire);
        // SAFETY: the block is ours until we hand it back below, and the kernel wrote a
        // consistent header and packets into it before setting the status.
        let (count, first) = unsafe {
            let h = &(*b).hdr.bh1;
            (h.num_pkts as usize, h.offset_to_first_pkt as usize)
        };
        let base: *const u8 = b.cast();
        let mut at = first;
        for _ in 0..count {
            if at + size_of::<libc::tpacket3_hdr>() > self.block_size {
                break;
            }
            // SAFETY: at is inside the block, which holds a tpacket3_hdr there; the kernel
            // aligns them.
            let h = unsafe { &*base.add(at).cast::<libc::tpacket3_hdr>() };
            let (mac, snap) = (h.tp_mac as usize, h.tp_snaplen as usize);
            if at + mac + snap <= self.block_size {
                // SAFETY: the bounds were just checked against the block.
                let frame = unsafe { std::slice::from_raw_parts(base.add(at + mac), snap) };
                let ts = Ts(u64::from(h.tp_sec) * 1_000_000_000 + u64::from(h.tp_nsec));
                f(ts, frame);
            }
            if h.tp_next_offset == 0 {
                break;
            }
            at += h.tp_next_offset as usize;
        }
        fence(Ordering::Release);
        // SAFETY: as above; handing the block back is a volatile store of its status.
        unsafe { std::ptr::addr_of_mut!((*b).hdr.bh1.block_status).write_volatile(libc::TP_STATUS_KERNEL) };
        self.next = (self.next + 1) % self.blocks;
        Ok(count)
    }

    /// Packets the kernel received and dropped since the previous call.
    pub fn stats(&self) -> io::Result<(u64, u64)> {
        let mut s = libc::tpacket_stats_v3 { tp_packets: 0, tp_drops: 0, tp_freeze_q_cnt: 0 };
        let mut len = size_of::<libc::tpacket_stats_v3>() as libc::socklen_t;
        // SAFETY: s and len are valid for the kernel to write.
        check(unsafe {
            libc::getsockopt(
                self.fd.as_raw_fd(),
                libc::SOL_PACKET,
                libc::PACKET_STATISTICS,
                (&mut s as *mut libc::tpacket_stats_v3).cast(),
                &mut len,
            )
        })?;
        Ok((u64::from(s.tp_packets), u64::from(s.tp_drops)))
    }
}

impl Drop for Ring {
    fn drop(&mut self) {
        // SAFETY: map and len are those that mmap returned, and nothing refers to them now.
        unsafe { libc::munmap(self.map.cast(), self.len) };
    }
}
