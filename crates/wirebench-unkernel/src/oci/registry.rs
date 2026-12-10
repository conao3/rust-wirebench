use serde_json::Value;
use sha2::{Digest, Sha256};
use std::io::{self, Read, Write};
use std::net::{IpAddr, ToSocketAddrs};
use std::time::Duration;
use url::Url;
use wasmtime::{Result, bail, format_err};

pub(super) const MAX_JSON: u64 = 4 << 20;

pub(super) fn sha256(digest: &str) -> Result<&str> {
    digest
        .strip_prefix("sha256:")
        .filter(|hex| {
            hex.len() == 64
                && hex
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        })
        .ok_or_else(|| format_err!("expected an OCI sha256 content digest"))
}

fn public_address(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => !crate::net::is_non_public_ipv4(ip),
        IpAddr::V6(ip) => {
            let [a, b, ..] = ip.segments();
            (a & 0xe000) == 0x2000
                && a != 0x2002
                && !(a == 0x2001 && (b < 0x200 || b == 0xdb8))
                && !(a == 0x3fff && b < 0x1000)
        }
    }
}

pub(super) struct Registry {
    agent: ureq::Agent,
    token_agent: ureq::Agent,
    origin: Url,
    token_realm: Option<Url>,
    token: Option<String>,
}

impl Registry {
    pub(super) fn new(authority: &str) -> Result<Self> {
        if authority.contains(['/', '@', '?', '#', '\\'])
            || authority.chars().any(char::is_whitespace)
        {
            bail!("invalid registry authority");
        }
        let origin = Url::parse(&format!("https://{authority}/"))?;
        let token_realm = std::env::var("UNKERNEL_RS_OCI_TOKEN_REALM")
            .ok()
            .as_deref()
            .and_then(|v| v.split_once('='))
            .filter(|(registry, _)| *registry == authority)
            .map(|(_, url)| Url::parse(url))
            .transpose()?;
        // Check the addresses that the socket actually connects to, including CDN
        // redirects. Checking the hostname before a second DNS lookup would race.
        let private = std::env::var("UNKERNEL_RS_OCI_PRIVATE_REGISTRY")
            .ok()
            .filter(|value| value == authority)
            .map(|_| {
                format!(
                    "{}:{}",
                    origin.host_str().unwrap(),
                    origin.port_or_known_default().unwrap()
                )
            });
        let agent = |redirects| {
            let private = private.clone();
            ureq::AgentBuilder::new()
                .https_only(true)
                .try_proxy_from_env(false)
                .redirects(redirects)
                .timeout(Duration::from_secs(300))
                .resolver(move |addr: &str| {
                    let allow_private = private.as_deref() == Some(addr);
                    let addresses: Vec<_> = addr
                        .to_socket_addrs()?
                        .filter(|s| allow_private || public_address(s.ip()))
                        .collect();
                    if addresses.is_empty() {
                        return Err(io::Error::other("registry destination denied"));
                    }
                    Ok(addresses)
                })
                .build()
        };
        Ok(Self {
            agent: agent(5),
            token_agent: agent(0),
            origin,
            token_realm,
            token: None,
        })
    }

    fn token_url(&self, challenge: &str) -> Result<Url> {
        let (realm, service, scope) = parse_www_authenticate(challenge)
            .ok_or_else(|| format_err!("unsupported OCI authentication challenge"))?;
        let mut url = Url::parse(&realm)?;
        let docker = self.origin.as_str() == "https://registry-1.docker.io/"
            && url.origin().ascii_serialization() == "https://auth.docker.io";
        if url.scheme() != "https"
            || !url.username().is_empty()
            || url.password().is_some()
            || url.fragment().is_some()
            || (url.origin() != self.origin.origin()
                && !docker
                && self.token_realm.as_ref() != Some(&url))
        {
            bail!("untrusted OCI token service origin");
        }
        for (key, value) in [("service", service), ("scope", scope)] {
            if let Some(value) = value {
                url.query_pairs_mut().append_pair(key, &value);
            }
        }
        Ok(url)
    }

    pub(super) fn get(&mut self, url: &str, accept: Option<&str>) -> Result<ureq::Response> {
        let mut request = self.agent.get(url);
        if let Some(a) = accept {
            request = request.set("Accept", a);
        }
        let authorized = |token: Option<&str>| {
            let mut r = request.clone();
            if let Some(t) = token {
                r = r.set("Authorization", &format!("Bearer {t}"));
            }
            r
        };
        match authorized(self.token.as_deref()).call() {
            Ok(response) => Ok(response),
            Err(ureq::Error::Status(401, response)) => {
                if Url::parse(response.get_url())?.origin() != self.origin.origin() {
                    bail!("refusing OCI authentication challenge from a redirect");
                }
                let url = self.token_url(
                    response
                        .header("www-authenticate")
                        .ok_or_else(|| format_err!("missing OCI token challenge"))?,
                )?;
                let response = self.token_agent.get(url.as_str()).call()?;
                if response.status() != 200 {
                    bail!("unexpected OCI token service status");
                }
                let body = read_json(response.into_reader(), 64 << 10, None)?;
                let token = body
                    .get("token")
                    .or_else(|| body.get("access_token"))
                    .and_then(Value::as_str)
                    .filter(|v| {
                        !v.is_empty()
                            && v.len() <= 16 << 10
                            && v.bytes().all(|b| b.is_ascii_graphic())
                    })
                    .ok_or_else(|| format_err!("invalid OCI bearer token"))?;
                self.token = Some(token.to_owned());
                Ok(authorized(Some(token)).call()?)
            }
            Err(e) => Err(e.into()),
        }
    }
}

fn parse_www_authenticate(header: &str) -> Option<(String, Option<String>, Option<String>)> {
    let (scheme, mut params) = header.trim().split_once(char::is_whitespace)?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return None;
    }
    let (mut realm, mut service, mut scope) = (None, None, None);
    loop {
        let (key, tail) = params.trim_start().split_once('=')?;
        let tail = tail.trim_start();
        let (value, rest) = if let Some(quoted) = tail.strip_prefix('"') {
            let mut chars = quoted.chars();
            let mut value = String::new();
            loop {
                match chars.next()? {
                    '"' => break,
                    '\\' => value.push(chars.next()?),
                    c => value.push(c),
                }
            }
            (value, chars.as_str())
        } else {
            let end = tail.find(',').unwrap_or(tail.len());
            (tail[..end].trim_end().to_owned(), &tail[end..])
        };
        let slot = match key.trim().to_ascii_lowercase().as_str() {
            "realm" => Some(&mut realm),
            "service" => Some(&mut service),
            "scope" => Some(&mut scope),
            _ => None,
        };
        if let Some(slot) = slot
            && slot.replace(value).is_some()
        {
            return None;
        }
        let rest = rest.trim_start();
        if rest.is_empty() {
            break;
        }
        params = rest.strip_prefix(',')?;
    }
    Some((realm?, service, scope))
}

pub(super) fn descriptor(value: &Value, limit: u64) -> Result<(&str, u64)> {
    let digest = value["digest"]
        .as_str()
        .ok_or_else(|| format_err!("missing OCI descriptor digest"))?;
    sha256(digest)?;
    let size = value["size"]
        .as_u64()
        .filter(|n| *n <= limit)
        .ok_or_else(|| format_err!("missing or oversized OCI descriptor size"))?;
    Ok((digest, size))
}

pub(super) fn copy_verified(
    mut reader: impl Read,
    mut writer: impl Write,
    digest: &str,
    size: u64,
) -> Result<()> {
    let expected = sha256(digest)?;
    let mut hash = Sha256::new();
    let mut remaining = size;
    let mut buf = [0; 65536];
    while remaining > 0 {
        let capacity = remaining.min(buf.len() as u64) as usize;
        let n = reader.read(&mut buf[..capacity])?;
        if n == 0 {
            bail!("truncated OCI blob");
        }
        writer.write_all(&buf[..n])?;
        hash.update(&buf[..n]);
        remaining -= n as u64;
    }
    if reader.read(&mut buf[..1])? != 0 || format!("{:x}", hash.finalize()) != expected {
        bail!("OCI blob size or SHA-256 mismatch");
    }
    Ok(())
}

pub(super) fn read_json(reader: impl Read, limit: u64, expected: Option<&str>) -> Result<Value> {
    let mut bytes = Vec::new();
    reader.take(limit + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        bail!("OCI JSON exceeds size limit");
    }
    if let Some(digest) = expected
        && format!("{:x}", Sha256::digest(&bytes)) != sha256(digest)?
    {
        bail!("OCI JSON digest mismatch");
    }
    Ok(serde_json::from_slice(&bytes)?)
}

pub(super) fn descriptor_json(
    registry: &mut Registry,
    base: &str,
    value: &Value,
    accept: Option<&str>,
) -> Result<Value> {
    let (digest, size) = descriptor(value, MAX_JSON)?;
    let mut bytes = Vec::new();
    copy_verified(
        registry
            .get(&format!("{base}/{digest}"), accept)?
            .into_reader(),
        &mut bytes,
        digest,
        size,
    )?;
    Ok(serde_json::from_slice(&bytes)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn descriptors_match_exact_bytes_and_size() -> Result<()> {
        let bytes = b"example blob";
        let digest = format!("sha256:{:x}", Sha256::digest(bytes));
        let size = bytes.len() as u64;
        copy_verified(&bytes[..], io::sink(), &digest, size)?;
        assert!(copy_verified(&bytes[..], io::sink(), &digest, size - 1).is_err());
        assert!(copy_verified(&bytes[..], io::sink(), &digest, size + 1).is_err());
        assert!(copy_verified(&b"example Blob"[..], io::sink(), &digest, size).is_err());
        assert!(descriptor(&serde_json::json!({"digest":digest,"size":size}), size - 1).is_err());
        assert!(read_json(&b"{} "[..], 2, None).is_err());
        Ok(())
    }

    #[test]
    fn token_services_require_a_trusted_https_origin() -> Result<()> {
        let mut registry = Registry::new("registry.example")?;
        let url = registry.token_url(r#"Bearer realm="https://registry.example/token",service="a&b",scope="repo:app:pull,push""#)?;
        assert_eq!(
            url.query(),
            Some("service=a%26b&scope=repo%3Aapp%3Apull%2Cpush")
        );
        for realm in [
            "http://registry.example",
            "https://other.example/token",
            "https://registry.example:444/token",
        ] {
            assert!(
                registry
                    .token_url(&format!("Bearer realm=\"{realm}\""))
                    .is_err()
            );
        }
        for ip in [
            "127.0.0.1",
            "10.0.0.1",
            "169.254.1.1",
            "::1",
            "fc00::1",
            "::ffff:127.0.0.1",
            "2002::1",
        ] {
            assert!(!public_address(ip.parse()?));
        }
        registry.token_realm = Some(Url::parse("https://auth.example/token")?);
        assert!(
            registry
                .token_url(r#"Bearer realm="https://auth.example/token""#)
                .is_ok()
        );
        assert!(
            registry
                .token_url(r#"Bearer realm="https://auth.example/another""#)
                .is_err()
        );
        Ok(())
    }
}
