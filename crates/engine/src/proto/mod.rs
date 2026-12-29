//! Application protocol parsers. They are chosen by what the first bytes look like, not by port.

pub mod asn1;
pub mod dns;
pub mod http;
pub mod krb;
pub mod ntlm;
pub mod quic;
pub mod rpc;
pub mod smb;
pub mod ssh;
pub mod tls;
pub mod x509;
