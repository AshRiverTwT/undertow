//! Lets rules read the fields of parsed messages.

use crate::event::{Cert, Dir, Dns, Kerberos, Ssh, Tls};
use crate::proto::http::Message;
use crate::rules::{Buf, View};
use std::borrow::Cow;

type Field<'a> = Option<Cow<'a, [u8]>>;

fn text(s: &str) -> Field<'_> {
    Some(Cow::Borrowed(s.as_bytes()))
}
fn opt(s: Option<&String>) -> Field<'_> {
    s.and_then(|s| text(s))
}

/// A message together with the recent payload of the stream that carried it.
pub struct WithPayload<'a>(pub &'a dyn View, pub &'a [u8]);

impl View for WithPayload<'_> {
    fn get(&self, b: Buf) -> Field<'_> {
        if b == Buf::Payload { Some(Cow::Borrowed(self.1)) } else { self.0.get(b) }
    }
}

pub struct HttpView<'a>(pub &'a Message, pub Dir);

impl View for HttpView<'_> {
    fn get(&self, b: Buf) -> Field<'_> {
        let m = self.0;
        let head = |n: &str| m.header(n).map(Cow::Borrowed);
        let owned = |v: Vec<u8>| Some(Cow::Owned(v));
        let raw = |v: &'_ [u8]| -> Field<'_> { Some(Cow::Owned(v.to_vec())) };
        match (b, self.1) {
            (Buf::HttpMethod, Dir::ToServer) => raw(&m.method),
            (Buf::HttpUri, Dir::ToServer) => Some(Cow::Borrowed(&m.uri)),
            (Buf::HttpUriRaw, Dir::ToServer) => Some(Cow::Borrowed(&m.uri_raw)),
            (Buf::HttpUserAgent, Dir::ToServer) => head("user-agent"),
            (Buf::HttpHost, Dir::ToServer) => {
                (m.header("host").is_some() || m.method == b"CONNECT").then(|| Cow::Owned(m.host()))
            }
            (Buf::HttpRequestBody, Dir::ToServer) if !m.body.is_empty() => Some(Cow::Borrowed(&m.body)),
            (Buf::HttpRequestLine, Dir::ToServer) => Some(Cow::Borrowed(&m.line)),
            (Buf::HttpReferer, Dir::ToServer) => head("referer"),
            (Buf::HttpAccept, Dir::ToServer) => head("accept"),
            (Buf::HttpAcceptEnc, Dir::ToServer) => head("accept-encoding"),
            (Buf::HttpAcceptLang, Dir::ToServer) => head("accept-language"),
            (Buf::HttpResponseBody, Dir::ToClient) if !m.body.is_empty() => Some(Cow::Borrowed(&m.body)),
            (Buf::HttpResponseLine, Dir::ToClient) => Some(Cow::Borrowed(&m.line)),
            (Buf::HttpStatus, Dir::ToClient) => raw(&m.status),
            (Buf::HttpReason, Dir::ToClient) => raw(&m.reason),
            (Buf::HttpServer, Dir::ToClient) => head("server"),
            (Buf::HttpLocation, Dir::ToClient) => head("location"),
            (Buf::HttpHeader, _) => owned(m.header_block()),
            (Buf::HttpHeaderRaw, _) => Some(Cow::Borrowed(&m.raw_headers)),
            (Buf::HttpHeaderNames, _) => {
                let mut v = b"\r\n".to_vec();
                for (n, _) in &m.headers {
                    v.extend(n);
                    v.extend(b"\r\n");
                }
                v.extend(b"\r\n");
                owned(v)
            }
            (Buf::HttpCookie, _) => m.cookie().map(Cow::Borrowed),
            (Buf::HttpProtocol, _) => raw(&m.version),
            (Buf::HttpContentType, _) => head("content-type"),
            (Buf::HttpContentLen, _) => head("content-length"),
            (Buf::HttpConnection, _) => head("connection"),
            _ => None,
        }
    }
}

pub struct DnsView<'a>(pub &'a Dns);

impl View for DnsView<'_> {
    fn get(&self, b: Buf) -> Field<'_> {
        (b == Buf::DnsQuery && !self.0.response).then_some(Cow::Borrowed(&self.0.raw_name[..]))
    }
}

impl View for Tls {
    fn get(&self, b: Buf) -> Field<'_> {
        let cert = |f: fn(&Cert) -> &String| self.cert.as_ref().and_then(|c| text(f(c)));
        match b {
            Buf::TlsSni => opt(self.sni.as_ref()),
            Buf::TlsSubject => cert(|c| &c.subject),
            Buf::TlsIssuer => cert(|c| &c.issuer),
            Buf::Ja3 => opt(self.ja3.as_ref()),
            Buf::Ja3s => opt(self.ja3s.as_ref()),
            Buf::Ja4 => opt(self.ja4.as_ref()),
            _ => None,
        }
    }
}

pub struct SshView<'a>(pub &'a Ssh, pub Dir);

impl View for SshView<'_> {
    fn get(&self, b: Buf) -> Field<'_> {
        let banner = match self.1 {
            Dir::ToServer => self.0.client.as_ref(),
            Dir::ToClient => self.0.server.as_ref(),
        };
        // "SSH-2.0-OpenSSH_9.6": the protocol version, then the software.
        let mut parts = banner?.splitn(3, '-').skip(1);
        let (proto, software) = (parts.next()?, parts.next().unwrap_or(""));
        match b {
            Buf::SshProto => text(proto),
            Buf::SshSoftware => text(software),
            Buf::Hassh => opt(self.0.hassh.as_ref()),
            Buf::HasshServer => opt(self.0.hassh_server.as_ref()),
            _ => None,
        }
    }
}

impl View for Kerberos {
    fn get(&self, b: Buf) -> Field<'_> {
        match b {
            Buf::KrbClient if !self.client.is_empty() => text(&self.client),
            Buf::KrbService if !self.service.is_empty() => text(&self.service),
            _ => None,
        }
    }
}
