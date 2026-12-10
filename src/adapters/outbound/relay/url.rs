use std::net::{Ipv4Addr, Ipv6Addr};

use crate::adapters::outbound::git::redact_credentials_in_text;
use crate::core::domain::{MAX_RELAY_URL_BYTES, contains_bidi_char, is_bidi_char};
use crate::error::ArlogError;

const MAX_DNS_HOSTNAME_BYTES: usize = 253;
const MAX_DNS_LABEL_BYTES: usize = 63;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayEndpoint {
    pub host: String,
    pub port: u16,
    pub is_ipv6: bool,
    pub normalized_url: String,
    pub host_header: String,
}

impl RelayEndpoint {
    pub fn socket_target(&self) -> (&str, u16) {
        (&self.host, self.port)
    }
}

/// Strictly parse a relay base URL (`http://<host>[:<port>][/]`).
/// Rejects `https://` (with private-tunnel guidance), embedded credentials (`@`),
/// query strings, fragments, non-root paths, leading-zero ports, port 0,
/// non-canonical numeric IPv4 literals, and control/BiDi characters.
pub fn parse_relay_url(raw: &str) -> Result<RelayEndpoint, ArlogError> {
    if raw.is_empty()
        || raw.len() > MAX_RELAY_URL_BYTES
        || raw.chars().any(|c| c.is_control() || c.is_whitespace())
        || contains_bidi_char(raw)
    {
        return Err(ArlogError::InvalidInput {
            field: "relay",
            reason: "relay URL must be non-empty, <= 256 bytes, without whitespace, control, or BiDi characters",
        });
    }

    let lower_prefix = raw.get(..8).unwrap_or("");
    if lower_prefix.eq_ignore_ascii_case("https://") {
        return Err(ArlogError::InvalidInput {
            field: "relay",
            reason: "https:// is not directly supported by the zero-dependency relay client; use http:// over a private network, SSH tunnel, Tailscale, or WireGuard",
        });
    }

    let scheme_prefix = raw.get(..7).unwrap_or("");
    if !scheme_prefix.eq_ignore_ascii_case("http://") {
        return Err(ArlogError::InvalidInput {
            field: "relay",
            reason: "relay URL must start with `http://`",
        });
    }

    let rest = raw.get(7..).unwrap_or("");
    if rest.is_empty() {
        return Err(ArlogError::InvalidInput {
            field: "relay",
            reason: "relay URL is missing host",
        });
    }
    if rest.contains('@') {
        return Err(ArlogError::InvalidInput {
            field: "relay",
            reason: "relay URL must not contain embedded userinfo credentials (`@`)",
        });
    }
    if rest.contains('?') || rest.contains('#') || rest.contains('\\') {
        return Err(ArlogError::InvalidInput {
            field: "relay",
            reason: "relay URL must not contain query strings, fragments, or backslashes",
        });
    }

    let authority = match rest.find('/') {
        None => rest,
        Some(idx) => {
            let path = rest.get(idx..).unwrap_or("");
            if path != "/" {
                return Err(ArlogError::InvalidInput {
                    field: "relay",
                    reason: "relay URL must not include a non-root path prefix",
                });
            }
            rest.get(..idx).unwrap_or("")
        }
    };

    if authority.is_empty() {
        return Err(ArlogError::InvalidInput {
            field: "relay",
            reason: "relay URL is missing host",
        });
    }

    let (host, port, is_ipv6) = if let Some(after_open) = authority.strip_prefix('[') {
        let Some((addr_raw, tail)) = after_open.split_once(']') else {
            return Err(ArlogError::InvalidInput {
                field: "relay",
                reason: "unclosed IPv6 bracket in relay URL",
            });
        };
        let ipv6: Ipv6Addr = addr_raw.parse().map_err(|_| ArlogError::InvalidInput {
            field: "relay",
            reason: "invalid IPv6 address in relay URL",
        })?;
        let port = parse_optional_port(tail)?;
        (ipv6.to_string(), port, true)
    } else {
        if authority.contains('[') || authority.contains(']') {
            return Err(ArlogError::InvalidInput {
                field: "relay",
                reason: "malformed brackets in relay URL host",
            });
        }
        let (host_raw, port) = match authority.split_once(':') {
            None => (authority, 80u16),
            Some((h, p)) => (h, parse_port_digits(p)?),
        };
        validate_hostname(host_raw)?;
        (host_raw.to_ascii_lowercase(), port, false)
    };

    let normalized_url = if is_ipv6 {
        format!("http://[{host}]:{port}")
    } else {
        format!("http://{host}:{port}")
    };
    let host_header = if is_ipv6 {
        if port == 80 {
            format!("[{host}]")
        } else {
            format!("[{host}]:{port}")
        }
    } else if port == 80 {
        host.clone()
    } else {
        format!("{host}:{port}")
    };

    Ok(RelayEndpoint {
        host,
        port,
        is_ipv6,
        normalized_url,
        host_header,
    })
}

/// Redact embedded credentials (including passwords containing `/` or `@`), query strings,
/// fragments, and control/BiDi characters from a raw relay URL before logging or error reporting.
pub fn redact_relay_url(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|&c| !c.is_control() && !is_bidi_char(c))
        .collect();
    let base = cleaned.split(['?', '#']).next().unwrap_or(&cleaned);
    let redacted = if let Some(scheme_idx) = base.find("://") {
        let prefix = base.get(..scheme_idx.saturating_add(3)).unwrap_or("");
        let rest = base.get(scheme_idx.saturating_add(3)..).unwrap_or("");
        if let Some(at_idx) = rest.rfind('@') {
            let after_at = rest.get(at_idx.saturating_add(1)..).unwrap_or("");
            format!("{prefix}***@{after_at}")
        } else {
            base.to_owned()
        }
    } else if let Some(at_idx) = base.rfind('@') {
        let after_at = base.get(at_idx.saturating_add(1)..).unwrap_or("");
        format!("***@{after_at}")
    } else {
        base.to_owned()
    };
    redact_credentials_in_text(&redacted)
}

fn parse_optional_port(tail: &str) -> Result<u16, ArlogError> {
    if tail.is_empty() {
        return Ok(80);
    }
    let Some(digits) = tail.strip_prefix(':') else {
        return Err(ArlogError::InvalidInput {
            field: "relay",
            reason: "unexpected characters after IPv6 address (expected `:port`)",
        });
    };
    parse_port_digits(digits)
}

fn parse_port_digits(digits: &str) -> Result<u16, ArlogError> {
    if digits.is_empty()
        || !digits.bytes().all(|b| b.is_ascii_digit())
        || (digits.len() > 1 && digits.starts_with('0'))
    {
        return Err(ArlogError::InvalidInput {
            field: "relay",
            reason: "relay port must be a canonical TCP port (1..=65535 without leading zeros)",
        });
    }
    let port: u16 = digits.parse().map_err(|_| ArlogError::InvalidInput {
        field: "relay",
        reason: "relay port out of range (1..=65535)",
    })?;
    if port == 0 {
        return Err(ArlogError::InvalidInput {
            field: "relay",
            reason: "relay port must be >= 1",
        });
    }
    Ok(port)
}

fn validate_hostname(host: &str) -> Result<(), ArlogError> {
    if host.is_empty()
        || host.len() > MAX_DNS_HOSTNAME_BYTES
        || host.starts_with('.')
        || host.ends_with('.')
        || host.contains("..")
    {
        return Err(ArlogError::InvalidInput {
            field: "relay",
            reason: "invalid relay hostname or IPv4 address",
        });
    }

    let mut all_numeric_like = true;
    for label in host.split('.') {
        if label.is_empty()
            || label.len() > MAX_DNS_LABEL_BYTES
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(ArlogError::InvalidInput {
                field: "relay",
                reason: "invalid RFC-1123 hostname label in relay URL",
            });
        }
        let is_hex_num = (label.starts_with("0x") || label.starts_with("0X"))
            && label.len() > 2
            && label.as_bytes()[2..].iter().all(u8::is_ascii_hexdigit);
        if !label.bytes().all(|b| b.is_ascii_digit()) && !is_hex_num {
            all_numeric_like = false;
        }
    }

    // Reject non-canonical IPv4 literals (octal `0177.0.0.1`, integer `2130706433`, hex `0x7f.1`,
    // shorthand `127.1`) so OS resolvers cannot alias different state keys to the same IP.
    if all_numeric_like {
        let parsed: Ipv4Addr = host.parse().map_err(|_| ArlogError::InvalidInput {
            field: "relay",
            reason: "numeric relay host must be a canonical dotted-decimal IPv4 address",
        })?;
        if parsed.to_string() != host {
            return Err(ArlogError::InvalidInput {
                field: "relay",
                reason: "numeric relay host must be a canonical dotted-decimal IPv4 address",
            });
        }
    }

    Ok(())
}
