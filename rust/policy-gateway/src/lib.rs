#![forbid(unsafe_code)]

//! Fail-closed target-scope primitives.
//!
//! This crate is an isolated proof of concept. It is not yet wired into the
//! Python MCP executor or the network connect path, so it is not an enforcement
//! boundary until those integrations are completed.

use std::net::IpAddr;
use std::str::FromStr;

use ipnet::IpNet;
use url::{Host, Url};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScopeError {
    ScopeNotConfigured,
    InvalidTarget(String),
    InvalidDomainRule(String),
    InvalidNetworkRule(String),
    OutOfScope(String),
    ResolvedAddressOutOfScope(String),
}

impl std::fmt::Display for ScopeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ScopeNotConfigured => {
                write!(f, "no target scope is configured; refusing network action")
            }
            Self::InvalidTarget(value) => write!(f, "invalid target: {value}"),
            Self::InvalidDomainRule(value) => write!(f, "invalid domain scope rule: {value}"),
            Self::InvalidNetworkRule(value) => write!(f, "invalid CIDR scope rule: {value}"),
            Self::OutOfScope(value) => write!(f, "target is outside the authorized scope: {value}"),
            Self::ResolvedAddressOutOfScope(value) => {
                write!(
                    f,
                    "resolved destination address is outside the authorized CIDR scope: {value}"
                )
            }
        }
    }
}

impl std::error::Error for ScopeError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NormalizedTarget {
    pub host: String,
    pub ip: Option<IpAddr>,
    pub scheme: Option<String>,
    pub port: Option<u16>,
}

#[derive(Debug, Clone, Default)]
pub struct TargetScope {
    domains: Vec<String>,
    networks: Vec<IpNet>,
}

impl TargetScope {
    /// Construct a scope from exact domain roots and IP networks.
    ///
    /// A domain rule allows that domain and its subdomains, but not suffix
    /// lookalikes (for example, notexample.com is not within example.com).
    pub fn new<I, D, N, C>(domains: I, networks: N) -> Result<Self, ScopeError>
    where
        I: IntoIterator<Item = D>,
        D: AsRef<str>,
        N: IntoIterator<Item = C>,
        C: AsRef<str>,
    {
        let mut normalized_domains = Vec::new();
        for item in domains {
            let raw = item.as_ref().trim();
            if raw.is_empty() {
                continue;
            }
            if raw
                .chars()
                .any(|c| c.is_whitespace() || "/:@?#*".contains(c))
            {
                return Err(ScopeError::InvalidDomainRule(raw.to_owned()));
            }

            let parsed = Url::parse(&format!("https://{raw}/"))
                .map_err(|_| ScopeError::InvalidDomainRule(raw.to_owned()))?;
            match parsed.host() {
                Some(Host::Domain(domain)) => {
                    let domain = domain.trim_end_matches('.').to_ascii_lowercase();
                    if domain.is_empty() {
                        return Err(ScopeError::InvalidDomainRule(raw.to_owned()));
                    }
                    normalized_domains.push(domain);
                }
                _ => return Err(ScopeError::InvalidDomainRule(raw.to_owned())),
            }
        }

        let mut parsed_networks = Vec::new();
        for item in networks {
            let raw = item.as_ref().trim();
            if raw.is_empty() {
                continue;
            }
            let network =
                IpNet::from_str(raw).map_err(|_| ScopeError::InvalidNetworkRule(raw.to_owned()))?;
            parsed_networks.push(network);
        }

        normalized_domains.sort();
        normalized_domains.dedup();
        parsed_networks.sort_by_key(|network| network.to_string());
        parsed_networks.dedup();

        Ok(Self {
            domains: normalized_domains,
            networks: parsed_networks,
        })
    }

    /// Parse comma-separated DARKMOON_SCOPE_DOMAINS and DARKMOON_SCOPE_CIDRS.
    pub fn from_csv(domains: &str, networks: &str) -> Result<Self, ScopeError> {
        Self::new(domains.split(','), networks.split(','))
    }

    /// Check the host part of a URL or a bare host/IP. Empty scope denies all.
    pub fn check_target(&self, input: &str) -> Result<NormalizedTarget, ScopeError> {
        if self.domains.is_empty() && self.networks.is_empty() {
            return Err(ScopeError::ScopeNotConfigured);
        }

        let raw = input.trim();
        if raw.is_empty() || raw.chars().any(|c| c.is_control() || c.is_whitespace()) {
            return Err(ScopeError::InvalidTarget(input.to_owned()));
        }

        if let Ok(ip) = raw.parse::<IpAddr>() {
            return self.check_ip(ip, None, None);
        }

        let url_text = if raw.contains("://") {
            raw.to_owned()
        } else {
            format!("https://{raw}/")
        };
        let parsed =
            Url::parse(&url_text).map_err(|_| ScopeError::InvalidTarget(input.to_owned()))?;

        if parsed.username() != "" || parsed.password().is_some() {
            return Err(ScopeError::InvalidTarget(
                "userinfo in target URL is not allowed".to_owned(),
            ));
        }
        if parsed.host().is_none() {
            return Err(ScopeError::InvalidTarget(input.to_owned()));
        }

        let scheme = Some(parsed.scheme().to_ascii_lowercase());
        let port = parsed.port_or_known_default();
        match parsed.host().expect("host checked above") {
            Host::Domain(domain) => {
                let host = domain.trim_end_matches('.').to_ascii_lowercase();
                let allowed = self.domains.iter().any(|rule| {
                    host == rule.as_str()
                        || host
                            .strip_suffix(rule.as_str())
                            .is_some_and(|prefix| prefix.ends_with('.'))
                });
                if !allowed {
                    return Err(ScopeError::OutOfScope(host));
                }
                Ok(NormalizedTarget {
                    host,
                    ip: None,
                    scheme,
                    port,
                })
            }
            Host::Ipv4(ip) => self.check_ip(IpAddr::V4(ip), scheme, port),
            Host::Ipv6(ip) => self.check_ip(IpAddr::V6(ip), scheme, port),
        }
    }

    /// Check a resolved address at connection time.
    ///
    /// Call this after DNS resolution and immediately before every outbound
    /// connection. Domain allowlisting alone is not sufficient protection from
    /// rebinding or a malicious DNS answer.
    pub fn check_resolved_ip(&self, ip: IpAddr) -> Result<(), ScopeError> {
        if self.networks.iter().any(|network| network.contains(&ip)) {
            Ok(())
        } else {
            Err(ScopeError::ResolvedAddressOutOfScope(ip.to_string()))
        }
    }

    fn check_ip(
        &self,
        ip: IpAddr,
        scheme: Option<String>,
        port: Option<u16>,
    ) -> Result<NormalizedTarget, ScopeError> {
        if !self.networks.iter().any(|network| network.contains(&ip)) {
            return Err(ScopeError::OutOfScope(ip.to_string()));
        }
        Ok(NormalizedTarget {
            host: ip.to_string(),
            ip: Some(ip),
            scheme,
            port,
        })
    }

    pub fn is_configured(&self) -> bool {
        !self.domains.is_empty() || !self.networks.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_scope() -> TargetScope {
        TargetScope::new(["example.com"], ["192.0.2.0/24", "2001:db8:abcd::/48"])
            .expect("valid test scope")
    }

    #[test]
    fn allows_domain_root_and_subdomains() {
        let scope = sample_scope();
        assert!(scope.check_target("example.com").is_ok());
        assert!(scope.check_target("https://api.example.com/v1").is_ok());
        assert!(
            scope
                .check_target("https://deep.api.example.com:8443/")
                .is_ok()
        );
    }

    #[test]
    fn rejects_domain_suffix_lookalikes() {
        let scope = sample_scope();
        assert!(matches!(
            scope.check_target("https://notexample.com"),
            Err(ScopeError::OutOfScope(_))
        ));
        assert!(matches!(
            scope.check_target("https://example.com.attacker.invalid"),
            Err(ScopeError::OutOfScope(_))
        ));
    }

    #[test]
    fn allows_only_addresses_inside_configured_networks() {
        let scope = sample_scope();
        assert!(scope.check_target("192.0.2.42").is_ok());
        assert!(scope.check_target("https://192.0.2.42:8443").is_ok());
        assert!(matches!(
            scope.check_target("192.0.3.42"),
            Err(ScopeError::OutOfScope(_))
        ));
    }

    #[test]
    fn handles_ipv6_literals_with_cidr_scope() {
        let scope = sample_scope();
        assert!(
            scope
                .check_target("https://[2001:db8:abcd::42]:8443")
                .is_ok()
        );
        assert!(matches!(
            scope.check_target("https://[2001:db8:abce::42]"),
            Err(ScopeError::OutOfScope(_))
        ));
    }

    #[test]
    fn checks_resolved_addresses_separately() {
        let scope = sample_scope();
        assert!(
            scope
                .check_resolved_ip("192.0.2.12".parse().unwrap())
                .is_ok()
        );
        assert!(matches!(
            scope.check_resolved_ip("203.0.113.12".parse().unwrap()),
            Err(ScopeError::ResolvedAddressOutOfScope(_))
        ));
    }

    #[test]
    fn empty_scope_fails_closed() {
        let scope = TargetScope::new(std::iter::empty::<&str>(), std::iter::empty::<&str>())
            .expect("empty scope is a valid configuration state");
        assert_eq!(
            scope.check_target("example.com"),
            Err(ScopeError::ScopeNotConfigured)
        );
    }

    #[test]
    fn rejects_credentials_and_control_characters() {
        let scope = sample_scope();
        assert!(matches!(
            scope.check_target("https://user:pass@example.com"),
            Err(ScopeError::InvalidTarget(_))
        ));
        assert!(matches!(
            scope.check_target(
                "example.com
attacker.invalid"
            ),
            Err(ScopeError::InvalidTarget(_))
        ));
    }

    #[test]
    fn rejects_invalid_scope_rules() {
        assert!(matches!(
            TargetScope::new(["https://example.com/path"], ["192.0.2.0/24"]),
            Err(ScopeError::InvalidDomainRule(_))
        ));
        assert!(matches!(
            TargetScope::new(["example.com"], ["192.0.2.999/24"]),
            Err(ScopeError::InvalidNetworkRule(_))
        ));
    }

    #[test]
    fn parses_csv_configuration() {
        let scope = TargetScope::from_csv("example.com, api.example.net", "192.0.2.0/24")
            .expect("valid CSV scope");
        assert!(scope.check_target("portal.api.example.net").is_ok());
        assert!(scope.check_target("https://outside.invalid").is_err());
    }
}
