use rustls::server::Acceptor;

const LIMIT: usize = 64 * 1024;

pub(super) fn normalize_authority(raw: &str) -> Option<String> {
    if raw.is_empty()
        || raw.bytes().any(|b| {
            b.is_ascii_control()
                || b.is_ascii_whitespace()
                || matches!(b, b'/' | b'\\' | b'@' | b'?' | b'#' | b':')
        })
    {
        return None;
    }
    let trimmed = raw.strip_suffix('.').unwrap_or(raw);
    if trimmed.is_empty()
        || trimmed.starts_with('.')
        || trimmed.ends_with('.')
        || trimmed.contains("..")
    {
        return None;
    }
    Some(trimmed.to_ascii_lowercase())
}

#[derive(Default)]
pub(super) struct Preface {
    pending: Vec<u8>,
    hello: Option<Acceptor>,
    http: bool,
    remaining_body: u64,
    pub(super) complete: bool,
    pub(super) tls: bool,
    pub(super) sni: Option<String>,
    pub(super) http_host: Option<String>,
}

impl Preface {
    pub(super) fn new_http() -> Self {
        Self {
            http: true,
            ..Self::default()
        }
    }

    pub(super) fn pending(&self) -> bool {
        !self.pending.is_empty()
    }

    /// Return only bytes that can be forwarded. Retain incomplete TLS or HTTP headers.
    pub(super) fn filter(
        &mut self,
        data: Vec<u8>,
        parse_http: bool,
        require_allowed: bool,
        port: u16,
        allowed: impl Fn(&str) -> bool,
    ) -> Result<Vec<u8>, ()> {
        if self.complete && !self.http {
            return Ok(data);
        }
        if data.is_empty() {
            return Ok(data);
        }
        if self.pending.is_empty() && !self.http && self.hello.is_none() {
            if data[0] == 22 {
                self.hello = Some(Acceptor::default());
            } else if parse_http {
                self.http = true;
            } else {
                if (20..=23).contains(&data[0]) {
                    return Err(());
                }
                self.complete = true;
                return Ok(data);
            }
        }
        if let Some(hello) = self.hello.as_mut() {
            if data.len() > LIMIT - self.pending.len() {
                return Err(());
            }
            self.pending.extend_from_slice(&data);
            let mut input = data.as_slice();
            while !input.is_empty() {
                if hello.read_tls(&mut input).map_err(|_| ())? == 0 {
                    return Err(());
                }
                if let Some(accepted) = hello.accept().map_err(|_| ())? {
                    let client_hello = accepted.client_hello();
                    if let Some(raw) = client_hello.server_name() {
                        let norm = normalize_authority(raw).ok_or(())?;
                        self.sni = Some(norm);
                    } else {
                        self.sni = None;
                    }
                    if require_allowed && !self.sni.as_deref().is_some_and(&allowed) {
                        return Err(());
                    }
                    self.hello = None;
                    self.complete = true;
                    self.tls = true;
                    return Ok(std::mem::take(&mut self.pending));
                }
            }
            return Ok(Vec::new());
        }

        let mut input = data.as_slice();
        let mut ready = Vec::new();
        while !input.is_empty() {
            if self.remaining_body != 0 {
                let n = self.remaining_body.min(input.len() as u64) as usize;
                ready.extend_from_slice(&input[..n]);
                self.remaining_body -= n as u64;
                input = &input[n..];
                continue;
            }
            let n = input
                .iter()
                .position(|&b| b == b'\n')
                .map_or(input.len(), |i| i + 1);
            if self.pending.len() + n > 16 * 1024 {
                return Err(());
            }
            self.pending.extend_from_slice(&input[..n]);
            input = &input[n..];
            if self.pending.last() == Some(&b'\n') && !self.pending.ends_with(b"\r\n") {
                return Err(());
            }
            if self.pending.ends_with(b"\r\n\r\n") {
                let (length, host) = validate_http(&self.pending, port, &allowed)?;
                if self.http_host.as_ref().is_some_and(|first| first != &host) {
                    return Err(());
                }
                self.http_host = Some(host);
                self.remaining_body = length;
                ready.append(&mut self.pending);
                self.complete = true;
            }
        }
        Ok(ready)
    }
}

const HTTP_METHOD_PREFIXES: &[&[u8]] = &[
    b"GET ",
    b"POST ",
    b"PUT ",
    b"HEAD ",
    b"DELETE ",
    b"PATCH ",
    b"OPTIONS ",
    b"CONNECT ",
];

/// Validates decrypted HTTP/1.x requests inside a `--mitm-tls` tunnel so the inner `Host`
/// authority matches the outer TLS SNI and network policy before bytes are forwarded upstream.
pub(super) enum MitmHttpGate {
    Detecting(Vec<u8>),
    Http(Box<Preface>),
    Passthrough,
}

impl Default for MitmHttpGate {
    fn default() -> Self {
        Self::Detecting(Vec::new())
    }
}

impl MitmHttpGate {
    pub(super) fn filter(
        &mut self,
        data: Vec<u8>,
        port: u16,
        require_http: bool,
        allowed: impl Fn(&str) -> bool,
    ) -> Result<Vec<u8>, ()> {
        if data.is_empty() {
            return Ok(data);
        }
        match self {
            Self::Passthrough => Ok(data),
            Self::Http(preface) => preface.filter(data, true, true, port, allowed),
            Self::Detecting(buf) => {
                buf.extend_from_slice(&data);
                if HTTP_METHOD_PREFIXES.iter().any(|m| buf.starts_with(m)) {
                    let buffered = std::mem::take(buf);
                    let mut preface = Preface::new_http();
                    let ready = preface.filter(buffered, true, true, port, allowed)?;
                    *self = Self::Http(Box::new(preface));
                    Ok(ready)
                } else if buf.len() < 8 && HTTP_METHOD_PREFIXES.iter().any(|m| m.starts_with(buf)) {
                    Ok(Vec::new())
                } else if require_http {
                    Err(())
                } else {
                    let buffered = std::mem::take(buf);
                    *self = Self::Passthrough;
                    Ok(buffered)
                }
            }
        }
    }

    pub(super) fn http_host(&self) -> Option<&str> {
        match self {
            Self::Http(preface) => preface.http_host.as_deref(),
            Self::Detecting(_) | Self::Passthrough => None,
        }
    }

    pub(super) fn flush_on_eof(&mut self, require_http: bool) -> Result<Vec<u8>, ()> {
        match self {
            Self::Http(preface) => {
                if preface.pending() {
                    Err(())
                } else {
                    Ok(Vec::new())
                }
            }
            Self::Detecting(buf) => {
                if buf.is_empty() {
                    Ok(Vec::new())
                } else if require_http {
                    Err(())
                } else {
                    let buffered = std::mem::take(buf);
                    *self = Self::Passthrough;
                    Ok(buffered)
                }
            }
            Self::Passthrough => Ok(Vec::new()),
        }
    }
}

fn validate_http(
    head: &[u8],
    port: u16,
    allowed: &impl Fn(&str) -> bool,
) -> Result<(u64, String), ()> {
    let mut lines = std::str::from_utf8(head).map_err(|_| ())?.split("\r\n");
    let mut request = lines.next().ok_or(())?.split(' ');
    let method = request.next().ok_or(())?;
    if !matches!(
        method,
        "GET" | "POST" | "PUT" | "HEAD" | "DELETE" | "PATCH" | "OPTIONS"
    ) || !request.next().is_some_and(|p| {
        p.starts_with('/') && !p.starts_with("//") && !p.bytes().any(|b| b.is_ascii_control())
    }) || !matches!(request.next(), Some("HTTP/1.0" | "HTTP/1.1"))
        || request.next().is_some()
    {
        return Err(());
    }
    let mut authority = None;
    let mut length = None;
    for line in lines.take_while(|line| !line.is_empty()) {
        let (key, value) = line.split_once(':').ok_or(())?;
        if key.is_empty()
            || !key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            || value.bytes().any(|b| b.is_ascii_control() && b != b'\t')
        {
            return Err(());
        }
        let value = value.trim_matches([' ', '\t']);
        match key.to_ascii_lowercase().as_str() {
            "host" => {
                let host = if let Some((host, p)) = value.split_once(':') {
                    if p.is_empty()
                        || !p.bytes().all(|b| b.is_ascii_digit())
                        || p.parse::<u16>() != Ok(port)
                    {
                        return Err(());
                    }
                    host
                } else {
                    value
                };
                let normalized = normalize_authority(host).ok_or(())?;
                if authority.is_some() || !allowed(&normalized) {
                    return Err(());
                }
                authority = Some(normalized);
            }
            "content-length" => {
                if length.is_some()
                    || value.is_empty()
                    || !value.bytes().all(|b| b.is_ascii_digit())
                {
                    return Err(());
                }
                length = Some(value.parse::<u64>().map_err(|_| ())?);
            }
            "transfer-encoding" | "upgrade" | "proxy-connection" => return Err(()),
            "connection"
                if !matches!(value.to_ascii_lowercase().as_str(), "close" | "keep-alive") =>
            {
                return Err(());
            }
            _ => {}
        }
    }
    let body_len = length.unwrap_or(0);
    if body_len > 0 && matches!(method, "GET" | "HEAD" | "OPTIONS" | "DELETE") {
        return Err(());
    }
    Ok((body_len, authority.ok_or(())?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn complete_client_hello_selects_the_authorized_name_across_reads() {
        use rustls::{ClientConfig, ClientConnection, RootCertStore};
        let provider = rustls::crypto::ring::default_provider();
        let config = ClientConfig::builder_with_provider(std::sync::Arc::new(provider))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(RootCertStore::empty())
            .with_no_client_auth();
        let mut client = ClientConnection::new(
            std::sync::Arc::new(config),
            "one.example".try_into().unwrap(),
        )
        .unwrap();
        let mut wire = Vec::new();
        client.write_tls(&mut wire).unwrap();
        let mut preface = Preface::default();
        let mut approved = Vec::new();
        for part in wire.chunks(7) {
            approved.extend(
                preface
                    .filter(part.to_vec(), true, true, 443, |name| name == "one.example")
                    .unwrap(),
            );
        }
        assert_eq!(approved, wire);
        assert!(preface.tls);
        assert_eq!(preface.sni.as_deref(), Some("one.example"));
        assert!(
            Preface::default()
                .filter(wire, true, true, 443, |name| name == "two.example")
                .is_err()
        );
    }

    #[test]
    fn checks_each_http_authority_before_forwarding() {
        let ok = |name: &str| name == "one.example";
        let mut p = Preface::default();
        assert!(
            p.filter(b"GET / HTTP/1.1\r\nHo".to_vec(), true, true, 80, ok)
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            p.filter(b"st: one.example\r\n\r\n".to_vec(), true, true, 80, ok)
                .unwrap(),
            b"GET / HTTP/1.1\r\nHost: one.example\r\n\r\n"
        );
        assert!(
            p.filter(
                b"GET / HTTP/1.1\r\nHost: two.example\r\n\r\n".to_vec(),
                true,
                true,
                80,
                ok
            )
            .is_err()
        );
    }

    #[test]
    fn rejects_bodyless_http_methods_with_nonzero_content_length() {
        let allow_all = |_: &str| true;
        for method in ["GET", "HEAD", "OPTIONS", "DELETE"] {
            let req = format!(
                "{method} / HTTP/1.1\r\nHost: one.example\r\nContent-Length: 5\r\n\r\nhello"
            );
            assert!(
                Preface::default()
                    .filter(req.into_bytes(), true, true, 80, allow_all)
                    .is_err(),
                "{method} with non-zero Content-Length must be rejected"
            );
            let zero_req =
                format!("{method} / HTTP/1.1\r\nHost: one.example\r\nContent-Length: 0\r\n\r\n");
            assert!(
                Preface::default()
                    .filter(zero_req.into_bytes(), true, true, 80, allow_all)
                    .is_ok(),
                "{method} with Content-Length: 0 should be accepted"
            );
        }
        let post_req = b"POST / HTTP/1.1\r\nHost: one.example\r\nContent-Length: 5\r\n\r\nhello";
        assert_eq!(
            Preface::default()
                .filter(post_req.to_vec(), true, true, 80, allow_all)
                .unwrap(),
            post_req
        );
    }

    #[test]
    fn validates_host_port_digits_and_trailing_dots() {
        let ok = |name: &str| name == "one.example";
        assert!(
            Preface::default()
                .filter(
                    b"GET / HTTP/1.1\r\nHost: one.example:+80\r\n\r\n".to_vec(),
                    true,
                    true,
                    80,
                    ok
                )
                .is_err()
        );
        assert!(
            Preface::default()
                .filter(
                    b"GET / HTTP/1.1\r\nHost: one.example..\r\n\r\n".to_vec(),
                    true,
                    true,
                    80,
                    ok
                )
                .is_err()
        );
        let mut p = Preface::default();
        assert!(
            p.filter(
                b"GET / HTTP/1.1\r\nHost: One.Example.:80\r\n\r\n".to_vec(),
                true,
                true,
                80,
                ok
            )
            .is_ok()
        );
        assert_eq!(p.http_host.as_deref(), Some("one.example"));
    }

    #[test]
    fn mitm_http_gate_enforces_sni_host_consistency() {
        let mut gate = MitmHttpGate::default();
        assert!(
            gate.filter(b"GE".to_vec(), 443, true, |h| h == "allowed.example")
                .unwrap()
                .is_empty()
        );
        assert!(
            gate.filter(
                b"T / HTTP/1.1\r\nHost: other.example\r\n\r\n".to_vec(),
                443,
                true,
                |h| h == "allowed.example"
            )
            .is_err()
        );

        let mut ok_gate = MitmHttpGate::default();
        let req = b"GET /ok HTTP/1.1\r\nHost: allowed.example\r\n\r\n";
        assert_eq!(
            ok_gate
                .filter(req.to_vec(), 443, true, |h| h == "allowed.example")
                .unwrap(),
            req
        );
        assert!(
            ok_gate
                .filter(
                    b"GET /second HTTP/1.1\r\nHost: other.example\r\n\r\n".to_vec(),
                    443,
                    true,
                    |h| h == "allowed.example"
                )
                .is_err()
        );
    }
}
