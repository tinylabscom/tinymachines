// Copied from mvm (crates/mvm-contract/src/policy/restricted_address.rs) at revision 4b76f41246dc and modified.
// Copyright 2025-2026 Ari Lerner. Licensed under Apache-2.0.

//! Which addresses a download may not reach.
//!
//! An IPv6 address that embeds an IPv4 one is judged by the IPv4 address it
//! reaches: IPv4-mapped and IPv4-compatible forms, NAT64 (`64:ff9b::/96`), 6to4
//! (`2002::/16`) and Teredo (`2001::/32`). Translation prefixes that only mean
//! something inside one network are refused whole.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// What makes `ip` off limits, or `None` for an ordinary public address.
pub(crate) fn classify(ip: IpAddr) -> Option<&'static str> {
    match ip {
        IpAddr::V4(v4) => classify_v4(v4),
        IpAddr::V6(v6) => classify_v6(v6),
    }
}

fn classify_v4(ip: Ipv4Addr) -> Option<&'static str> {
    // 198.18.0.0/15 is not public either, but local proxies answer DNS with it.
    let [a, b, c, _] = ip.octets();
    Some(match (a, b) {
        // Connecting to 0.0.0.0 reaches the local host on Linux.
        (0, _) => "an unspecified address",
        (127, _) => "a loopback address",
        // Cloud instance metadata is served here.
        (169, 254) => "a link-local address",
        (100, 64..=127) => "a shared (carrier-grade NAT) address",
        (10, _) | (172, 16..=31) | (192, 168) => "a private address",
        (224..=239, _) => "a multicast address",
        (240..=255, _) => "a reserved address",
        (192, 0) if c == 0 => "a reserved address",
        _ => return None,
    })
}

fn classify_v6(ip: Ipv6Addr) -> Option<&'static str> {
    if ip.is_unspecified() {
        return Some("an unspecified address");
    }
    if ip.is_loopback() {
        return Some("a loopback address");
    }
    if let Some(v4) = embedded_v4(ip) {
        return classify_v4(v4);
    }
    match ip.segments() {
        // Local-use NAT64: where in it the IPv4 address sits is up to the network.
        [0x0064, 0xff9b, 1, ..] => return Some("a private address"),
        [0, 0, 0, 0, 0xffff, 0, ..] => return Some("a translated address"),
        _ => {}
    }
    match ip.segments()[0] {
        0xfe80..=0xfebf => Some("a link-local address"),
        // Unique-local, and the deprecated site-local block.
        0xfc00..=0xfdff | 0xfec0..=0xfeff => Some("a private address"),
        0xff00..=0xffff => Some("a multicast address"),
        _ => None,
    }
}

/// The IPv4 address a mapped, translated or tunnelled IPv6 form reaches.
fn embedded_v4(ip: Ipv6Addr) -> Option<Ipv4Addr> {
    let s = ip.segments();
    let v4 = |high: u16, low: u16| Ipv4Addr::from(u32::from(high) << 16 | u32::from(low));
    match s {
        // Mapped, IPv4-compatible, and the public NAT64 prefix.
        [0, 0, 0, 0, 0, 0 | 0xffff, high, low] | [0x0064, 0xff9b, 0, 0, 0, 0, high, low] => {
            Some(v4(high, low))
        }
        [0x2002, high, low, ..] => Some(v4(high, low)),
        // Teredo inverts the client address.
        [0x2001, 0, .., high, low] => Some(v4(!high, !low)),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn every_restricted_range_is_refused() {
        for (addr, kind) in [
            ("169.254.169.254", "link-local"),
            ("169.254.170.2", "link-local"),
            ("100.100.100.200", "shared"),
            ("fd00:ec2::254", "private"),
            ("127.0.0.1", "loopback"),
            ("127.255.0.9", "loopback"),
            ("::1", "loopback"),
            ("0.0.0.0", "unspecified"),
            ("0.1.2.3", "unspecified"),
            ("::", "unspecified"),
            ("169.254.1.1", "link-local"),
            ("fe80::1", "link-local"),
            ("febf:ffff::1", "link-local"),
            ("100.64.0.1", "shared"),
            ("100.127.255.254", "shared"),
            ("10.1.2.3", "private"),
            ("172.16.0.1", "private"),
            ("172.31.255.255", "private"),
            ("192.168.1.1", "private"),
            ("fc00::1", "private"),
            ("fd12:3456::1", "private"),
            ("fec0::1", "private"),
            ("224.0.0.1", "multicast"),
            ("239.255.255.250", "multicast"),
            ("ff02::1", "multicast"),
            ("240.0.0.1", "reserved"),
            ("255.255.255.255", "reserved"),
            // Embedded forms, by the address they reach.
            ("::ffff:169.254.169.254", "link-local"),
            ("::ffff:10.0.0.1", "private"),
            ("::ffff:127.0.0.1", "loopback"),
            ("::169.254.169.254", "link-local"),
            ("::127.0.0.1", "loopback"),
            ("64:ff9b::a9fe:a9fe", "link-local"),
            ("64:ff9b::7f00:1", "loopback"),
            ("64:ff9b:1::a00:1", "private"),
            ("64:ff9b:1::5db8:d822", "private"),
            ("64:ff9b:1:ffff:ffff:ffff:ffff:ffff", "private"),
            ("::ffff:0:10.0.0.1", "translated"),
            ("::ffff:0:93.184.216.34", "translated"),
            ("192.0.0.1", "reserved"),
            ("192.0.0.255", "reserved"),
            ("::ffff:192.0.0.170", "reserved"),
            ("2002:a9fe:a9fe::1", "link-local"),
            ("2002:0a00:0001::", "private"),
            ("2001:0:4136:e378:8000:63bf:80ff:fffe", "loopback"),
        ] {
            let got = classify(ip(addr));
            assert!(got.is_some_and(|why| why.contains(kind)), "{addr}: {got:?}");
        }
    }

    #[test]
    fn a_teredo_client_address_is_inverted_in_both_halves() {
        let teredo = "2001:0:4136:e378:8000:63bf:f5ff:fefe".parse().unwrap();
        assert_eq!(embedded_v4(teredo), Some(Ipv4Addr::new(10, 0, 1, 1)));
    }

    #[test]
    fn public_addresses_are_allowed() {
        for addr in [
            "1.1.1.1",
            "9.255.255.255",
            "11.0.0.0",
            "93.184.216.34",
            "100.63.255.255",
            "100.128.0.0",
            "126.255.255.255",
            "128.0.0.0",
            "169.253.255.255",
            "169.255.0.0",
            "172.15.255.255",
            "172.32.0.0",
            "192.167.255.255",
            "191.255.255.255",
            "192.0.1.0",
            "198.18.0.1",
            "198.19.255.255",
            "64:ff9b:2::1",
            "192.169.0.0",
            "2606:4700:4700::1111",
            "2001:4860:4860::8888",
            "::ffff:93.184.216.34",
            "64:ff9b::5db8:d822",
            "2002:5db8:d822::1",
        ] {
            assert_eq!(classify(ip(addr)), None, "{addr}");
        }
    }
}
