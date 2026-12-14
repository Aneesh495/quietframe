use crate::error::{QfError, QfResult};
use crate::idna::{normalize_host, NormalizedHost};
use serde::{Deserialize, Serialize};

/// Canonicalized URL structure used uniformly across parsing, evaluation, and privacy redaction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanonicalUrl {
    pub scheme: String,
    pub host: NormalizedHost,
    pub port: Option<u16>,
    pub path: String,
    pub query: Option<String>,
    pub canonical: String,
    pub host_and_path: String,
}

impl CanonicalUrl {
    /// Parses and normalizes an HTTP/HTTPS/WS/WSS/FTP/DATA-free network URL.
    pub fn parse(raw: &str) -> QfResult<Self> {
        let trimmed = raw.trim();
        let (scheme_raw, rest) = trimmed
            .split_once("://")
            .ok_or_else(|| QfError::invalid_url(format!("missing scheme separator in '{trimmed}'")))?;

        let scheme = scheme_raw.to_ascii_lowercase();
        if scheme.is_empty()
            || !scheme
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'-' || b == b'.')
        {
            return Err(QfError::invalid_url(format!("invalid scheme '{scheme_raw}'")));
        }

        // Strip fragment
        let without_fragment = rest.split('#').next().unwrap_or(rest);
        let (authority_raw, path_and_query) = match without_fragment.find('/') {
            Some(idx) => (&without_fragment[..idx], &without_fragment[idx..]),
            None => match without_fragment.find('?') {
                Some(qidx) => (&without_fragment[..qidx], &without_fragment[qidx..]),
                None => (without_fragment, "/"),
            },
        };

        // Strip optional userinfo safely
        let host_port = authority_raw
            .rsplit_once('@')
            .map(|(_, hp)| hp)
            .unwrap_or(authority_raw);

        let (host_raw, port_opt) = split_host_port(host_port)?;
        let host = normalize_host(host_raw)?;

        // Canonicalize default ports
        let port = match (scheme.as_str(), port_opt) {
            ("http" | "ws", Some(80)) => None,
            ("https" | "wss", Some(443)) => None,
            (_, p) => p,
        };

        let (raw_path, query) = match path_and_query.split_once('?') {
            Some((p, q)) => (
                if p.is_empty() { "/" } else { p },
                Some(q.to_string()),
            ),
            None => (
                if path_and_query.is_empty() {
                    "/"
                } else {
                    path_and_query
                },
                None,
            ),
        };

        let path = normalize_path(raw_path);
        let port_suffix = port.map(|p| format!(":{p}")).unwrap_or_default();
        let query_suffix = query
            .as_deref()
            .map(|q| format!("?{q}"))
            .unwrap_or_default();

        let host_and_path = format!("{}{}{}{}", host.ascii, port_suffix, path, query_suffix);
        let canonical = format!("{scheme}://{host_and_path}");

        Ok(Self {
            scheme,
            host,
            port,
            path,
            query,
            canonical,
            host_and_path,
        })
    }

    /// Returns a privacy-preserving representation stripping query parameters and paths beyond origin.
    pub fn redacted_origin(&self) -> String {
        match self.port {
            Some(p) => format!("{}://{}:{}", self.scheme, self.host.ascii, p),
            None => format!("{}://{}", self.scheme, self.host.ascii),
        }
    }

    /// Returns path without query parameters for safe diagnostics.
    pub fn redacted_path_only(&self) -> String {
        match self.port {
            Some(p) => format!("{}://{}:{}{}", self.scheme, self.host.ascii, p, self.path),
            None => format!("{}://{}{}", self.scheme, self.host.ascii, self.path),
        }
    }
}

fn split_host_port(authority: &str) -> QfResult<(&str, Option<u16>)> {
    if authority.is_empty() {
        return Err(QfError::invalid_url("empty authority in URL"));
    }
    if authority.starts_with('[') {
        if let Some(close) = authority.find(']') {
            let host = &authority[..=close];
            let rem = &authority[close + 1..];
            if rem.is_empty() {
                return Ok((host, None));
            }
            if let Some(port_str) = rem.strip_prefix(':') {
                let port: u16 = port_str
                    .parse()
                    .map_err(|_| QfError::invalid_url(format!("invalid port '{port_str}'")))?;
                return Ok((host, Some(port)));
            }
            return Err(QfError::invalid_url(format!(
                "malformed IPv6 authority '{authority}'"
            )));
        }
        return Err(QfError::invalid_url("unclosed IPv6 bracket in authority"));
    }
    if let Some((host, port_str)) = authority.rsplit_once(':') {
        if port_str.is_empty() {
            return Ok((host, None));
        }
        let port: u16 = port_str
            .parse()
            .map_err(|_| QfError::invalid_url(format!("invalid port '{port_str}'")))?;
        return Ok((host, Some(port)));
    }
    Ok((authority, None))
}

fn normalize_path(raw: &str) -> String {
    let mut stack: Vec<&str> = Vec::new();
    let leading_slash = raw.starts_with('/');
    let trailing_slash = raw.ends_with('/') && raw.len() > 1;
    for seg in raw.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                stack.pop();
            }
            other => stack.push(other),
        }
    }
    let mut out = String::new();
    if leading_slash {
        out.push('/');
    }
    out.push_str(&stack.join("/"));
    if trailing_slash && !out.ends_with('/') {
        out.push('/');
    }
    if out.is_empty() {
        out.push('/');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonicalizes_ports_paths_and_idna() {
        let u = CanonicalUrl::parse("HTTPS://User:Pass@Ads.München.de:443/a/b/../c/?token=secret#frag")
            .expect("parse");
        assert_eq!(u.scheme, "https");
        assert_eq!(u.host.ascii, "ads.xn--mnchen-3ya.de");
        assert_eq!(u.port, None);
        assert_eq!(u.path, "/a/c/");
        assert_eq!(u.query.as_deref(), Some("token=secret"));
        assert_eq!(
            u.canonical,
            "https://ads.xn--mnchen-3ya.de/a/c/?token=secret"
        );
        assert_eq!(u.redacted_origin(), "https://ads.xn--mnchen-3ya.de");
    }

    #[test]
    fn handles_ipv6_literals_and_non_default_ports() {
        let u = CanonicalUrl::parse("http://[2001:db8::1]:8080/ads/banner.png").expect("parse");
        assert_eq!(u.host.ascii, "[2001:db8::1]");
        assert_eq!(u.port, Some(8080));
        assert!(u.host.is_ip_literal);
    }
}
