//! DCE/RPC, over TCP or a named pipe.
//!
//! Most Windows lateral movement ends in a handful of remote procedure calls. The arguments are
//! usually encrypted, but the interface and the operation number are not, and those two are
//! enough to tell "create a service" or "replicate the password database" from routine traffic.

use super::ntlm::{self, Auth};
use crate::event::Rpc;
use ahash::AHashMap;
use undertow_packet::cursor::Cursor;

const MAX_BUF: usize = 128 * 1024;
const MAX_CONTEXTS: usize = 64;

/// Interface id, name, and the operations worth naming.
type Interface = (&'static str, &'static str, &'static [(u16, &'static str)]);

const INTERFACES: &[Interface] = &[
    (
        "367abb81-9844-35f1-ad32-98f038001003",
        "svcctl",
        &[
            (12, "CreateServiceW"),
            (24, "CreateServiceA"),
            (19, "StartServiceW"),
            (31, "StartServiceA"),
            (44, "CreateServiceWOW64A"),
            (45, "CreateServiceWOW64W"),
            (2, "DeleteService"),
        ],
    ),
    (
        "e3514235-4b06-11d1-ab04-00c04fc2dcd2",
        "drsuapi",
        &[(3, "DsGetNCChanges"), (5, "DsReplicaAdd"), (12, "DsCrackNames")],
    ),
    (
        "12345678-1234-abcd-ef00-01234567cffb",
        "netlogon",
        &[
            (4, "NetrServerReqChallenge"),
            (15, "NetrServerAuthenticate2"),
            (26, "NetrServerAuthenticate3"),
            (30, "NetrServerPasswordSet2"),
        ],
    ),
    (
        "86d35949-83c9-4044-b424-db363231fd0c",
        "ITaskSchedulerService",
        &[(1, "SchRpcRegisterTask"), (12, "SchRpcRun")],
    ),
    ("1ff70682-0a51-30e8-076d-740be8cee98b", "atsvc", &[(0, "NetrJobAdd")]),
    (
        "12345778-1234-abcd-ef00-0123456789ac",
        "samr",
        &[
            (13, "SamrEnumerateUsersInDomain"),
            (25, "SamrGetMembersInGroup"),
            (33, "SamrGetMembersInAlias"),
            (38, "SamrChangePasswordUser"),
            (50, "SamrCreateUser2InDomain"),
            (58, "SamrSetInformationUser2"),
        ],
    ),
    ("12345778-1234-abcd-ef00-0123456789ab", "lsarpc", &[(43, "LsarRetrievePrivateData")]),
    ("4b324fc8-1670-01d3-1278-5a47bf6ee188", "srvsvc", &[(12, "NetrSessionEnum"), (15, "NetrShareEnum")]),
    ("6bffd098-a112-3610-9833-46c3f87e345a", "wkssvc", &[(2, "NetrWkstaUserEnum")]),
    (
        "338cd001-2244-31f1-aaaa-900038001003",
        "winreg",
        &[(20, "BaseRegSaveKey"), (22, "BaseRegSetValue"), (6, "BaseRegCreateKey")],
    ),
    (
        "12345678-1234-abcd-ef00-0123456789ab",
        "spoolss",
        &[(65, "RpcRemoteFindFirstPrinterChangeNotificationEx"), (89, "RpcAddPrinterDriverEx")],
    ),
    ("76f03f96-cdfd-44fc-a22c-64950a001209", "IRemoteWinspool", &[(39, "RpcAsyncAddPrinterDriver")]),
    (
        "c681d488-d850-11d0-8c52-00c04fd90f7e",
        "efsrpc",
        &[(0, "EfsRpcOpenFileRaw"), (4, "EfsRpcEncryptFileSrv"), (5, "EfsRpcDecryptFileSrv")],
    ),
    (
        "df1941c5-fe89-4e79-bf10-463657acf44d",
        "efsrpc",
        &[(0, "EfsRpcOpenFileRaw"), (4, "EfsRpcEncryptFileSrv"), (5, "EfsRpcDecryptFileSrv")],
    ),
    (
        "4fc742e0-4a10-11cf-8273-00aa004ae673",
        "dfsnm",
        &[(12, "NetrDfsAddStdRoot"), (13, "NetrDfsRemoveStdRoot")],
    ),
    ("9556dc99-828c-11cf-a37e-00aa003240c7", "IWbemServices", &[(24, "ExecMethod"), (20, "ExecQuery")]),
    ("000001a0-0000-0000-c000-000000000046", "IRemoteSCMActivator", &[(4, "RemoteCreateInstance")]),
    ("4d9f4ab8-7d1c-11cf-861e-0020af6e7c57", "IRemoteActivation", &[(0, "RemoteActivation")]),
    ("e1af8308-5d1f-11c9-91a4-08002b14a0fa", "epmapper", &[(2, "ept_lookup"), (3, "ept_map")]),
    (
        "82273fdc-e32a-18c3-3f78-827929dc23ea",
        "eventlog",
        &[(0, "ElfrClearELFW"), (1, "ElfrBackupELFW"), (7, "ElfrOpenELW")],
    ),
    ("f6beaff7-1e19-4fbb-9f8f-b89e2018337c", "even6", &[(6, "EvtRpcClearLog")]),
    ("3dde7c30-165d-11d1-ab8f-00805f14db40", "bkrp", &[(0, "BackuprKey")]),
];

fn uuid(b: &[u8; 16]) -> String {
    let w = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
    let (x, y) = (u16::from_le_bytes([b[4], b[5]]), u16::from_le_bytes([b[6], b[7]]));
    let h = crate::event::hex(&b[8..]);
    format!("{w:08x}-{x:04x}-{y:04x}-{}-{}", &h[..4], &h[4..])
}

pub fn looks_like_rpc(d: &[u8]) -> Option<bool> {
    if d.len() < 10 {
        return if d.iter().zip([5, 0]).all(|(a, b)| *a == b) { None } else { Some(false) };
    }
    Some(d[..2] == [5, 0] && d[2] == 11 && d[4] == 0x10 && u16::from_le_bytes([d[8], d[9]]) >= 28)
}

#[derive(Default)]
pub struct Parser {
    contexts: AHashMap<u16, String>,
    buf: Vec<u8>,
}

#[derive(Default)]
pub struct Found {
    pub calls: Vec<Rpc>,
    pub auth: Option<Auth>,
}

impl Parser {
    /// Feeds client bytes of a stream that may split or join messages.
    pub fn stream(&mut self, data: &[u8], out: &mut Found) -> Option<()> {
        self.buf.extend(data);
        let mut at = 0;
        while let Some(h) = self.buf.get(at..at + 10) {
            let len = usize::from(u16::from_le_bytes([h[8], h[9]]));
            if h[0] != 5 || len < 16 {
                return None;
            }
            let Some(m) = self.buf.get(at..at + len).map(<[u8]>::to_vec) else { break };
            self.message(&m, out);
            at += len;
        }
        self.buf.drain(..at);
        (self.buf.len() <= MAX_BUF).then_some(())
    }

    pub fn message(&mut self, m: &[u8], out: &mut Found) -> Option<()> {
        let mut c = Cursor::new(m);
        // Every current system sends little-endian, which the 0x10 announces.
        let (ver, _, ty, fl, drep) = (c.u8()?, c.u8()?, c.u8()?, c.u8()?, c.u32()?);
        if ver != 5 || drep >> 24 != 0x10 {
            return None;
        }
        let (_frag, auth_len, _call) = (c.u16le()?, c.u16le()? as usize, c.u32le()?);
        if auth_len > 0 && out.auth.is_none() && matches!(ty, 11 | 14 | 16) {
            out.auth = m.get(m.len().checked_sub(auth_len)?..).and_then(ntlm::find_auth);
        }
        match ty {
            // Bind and alter context: which interface each context number stands for.
            11 | 14 => {
                c.skip(8)?;
                let n = c.u8()?;
                c.skip(3)?;
                for _ in 0..n {
                    let id = c.u16le()?;
                    let transfers = c.u8()? as usize;
                    c.skip(1)?;
                    let iface = uuid(&c.array()?);
                    c.skip(4 + transfers * 20)?;
                    if self.contexts.len() < MAX_CONTEXTS {
                        self.contexts.insert(id, iface);
                    }
                }
            }
            // Request. Only the first fragment of a long call counts.
            0 if fl & 1 != 0 => {
                c.skip(4)?;
                let (ctx, opnum) = (c.u16le()?, c.u16le()?);
                if fl & 0x80 != 0 {
                    c.skip(16)?;
                }
                let interface = self.contexts.get(&ctx)?.clone();
                let known = INTERFACES.iter().find(|i| i.0 == interface);
                let name = known.map_or("", |i| i.1);
                let operation = known.and_then(|i| i.2.iter().find(|o| o.0 == opnum)).map_or("", |o| o.1);
                // The client credential comes just before the last field, which is four bytes.
                // A signed or sealed call ends in an eight-byte trailer and the signature.
                let stub = c.rest();
                let stub = &stub[..stub.len().saturating_sub(if auth_len > 0 { auth_len + 8 } else { 0 })];
                let zero_credential = name == "netlogon"
                    && matches!(opnum, 15 | 26)
                    && stub.len() > 12
                    && stub[stub.len() - 12..stub.len() - 4] == [0; 8];
                out.calls.push(Rpc { interface, name, opnum, operation, zero_credential });
            }
            _ => {}
        }
        Some(())
    }
}

fn header(ty: u8, body: &[u8]) -> Vec<u8> {
    let mut m = vec![5, 0, ty, 3, 0x10, 0, 0, 0];
    m.extend((16 + body.len() as u16).to_le_bytes());
    m.extend([0, 0, 1, 0, 0, 0]);
    m.extend(body);
    m
}

/// Encodes a bind to a named interface. Used by the tests and the traffic lab.
pub fn build_bind(name: &str) -> Vec<u8> {
    let id = INTERFACES.iter().find(|i| i.1 == name).expect("unknown interface").0;
    let h: Vec<u8> = id.split('-').enumerate().fold(Vec::new(), |mut o, (i, p)| {
        let mut b: Vec<u8> =
            (0..p.len()).step_by(2).map(|j| u8::from_str_radix(&p[j..j + 2], 16).unwrap_or(0)).collect();
        if i < 3 {
            b.reverse();
        }
        o.extend(b);
        o
    });
    let mut b = vec![0xb8, 0x10, 0xb8, 0x10, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 1, 0];
    b.extend(h);
    b.extend([1, 0, 0, 0]);
    b.extend([
        4, 0x5d, 0x88, 0x8a, 0xeb, 0x1c, 0xc9, 0x11, 0x9f, 0xe8, 8, 0, 0x2b, 0x10, 0x48, 0x60, 2, 0, 0, 0,
    ]);
    header(11, &b)
}

pub fn build_request(opnum: u16, stub: &[u8]) -> Vec<u8> {
    let mut b = (stub.len() as u32).to_le_bytes().to_vec();
    b.extend([0, 0]);
    b.extend(opnum.to_le_bytes());
    b.extend(stub);
    header(0, &b)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn names_the_call() {
        let mut wire = build_bind("drsuapi");
        wire.extend(build_request(3, &[0xee; 40]));
        assert_eq!(looks_like_rpc(&wire), Some(true));
        for step in [1, 13, 4096] {
            let (mut p, mut f) = (Parser::default(), Found::default());
            wire.chunks(step).for_each(|c| p.stream(c, &mut f).unwrap());
            assert_eq!((f.calls[0].name, f.calls[0].operation), ("drsuapi", "DsGetNCChanges"));
        }
    }

    #[test]
    fn notices_an_all_zero_credential() {
        let (mut p, mut f) = (Parser::default(), Found::default());
        let mut stub = vec![0x41; 30];
        stub.extend([0; 8]);
        stub.extend(0x212f_ffff_u32.to_le_bytes());
        p.message(&build_bind("netlogon"), &mut f);
        p.message(&build_request(26, &stub), &mut f);
        stub[31] = 9;
        p.message(&build_request(26, &stub), &mut f);
        assert_eq!(f.calls.iter().map(|c| c.zero_credential).collect::<Vec<_>>(), [true, false]);
    }

    proptest! {
        #[test]
        fn never_panics(cut in 0usize..150, hits in proptest::collection::vec((0usize..150, any::<u8>()), 0..6)) {
            let mut m = build_bind("svcctl");
            m.extend(build_request(12, &[1; 20]));
            for (i, b) in hits { if let Some(x) = m.get_mut(i) { *x = b; } }
            m.truncate(cut);
            Parser::default().stream(&m, &mut Found::default());
        }
    }
}
