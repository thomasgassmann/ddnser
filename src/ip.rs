use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use futures::StreamExt;
use public_ip::{Version, dns, http};

pub fn is_public_ipv4(ip: &Ipv4Addr) -> bool {
    let octets = ip.octets();
    // 100.64.0.0/10 (CGNAT) has no stable is_shared() yet.
    let cgnat = octets[0] == 100 && (64..128).contains(&octets[1]);
    !(ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_documentation()
        || ip.is_unspecified()
        || cgnat)
}

/// Global unicast (2000::/3) outside the documentation prefix 2001:db8::/32.
pub fn is_public_ipv6(ip: &Ipv6Addr) -> bool {
    let segments = ip.segments();
    segments[0] & 0xe000 == 0x2000 && !(segments[0] == 0x2001 && segments[1] == 0x0db8)
}

pub fn is_public_ip(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => is_public_ipv4(ip),
        IpAddr::V6(ip) => is_public_ipv6(ip),
    }
}

/// First public IPv4 in a dyndns2 `myip` parameter (routers may send a
/// comma-separated list, possibly mixing in IPv6).
pub fn parse_myip(raw: &str) -> Option<Ipv4Addr> {
    raw.split(',')
        .filter_map(|part| part.trim().parse::<Ipv4Addr>().ok())
        .find(is_public_ipv4)
}

/// Akamai answers `whoami.akamai.net` (IN A) with the querying address.
const DNS_AKAMAI_V4: &dyn public_ip::Resolver<'static> = &dns::Resolver::new_static(
    "whoami.akamai.net",
    &[IpAddr::V4(Ipv4Addr::new(193, 108, 91, 1))], // ns1-1.akamaitech.net
    53,
    dns::QueryMethod::A,
);

const HTTP_ICANHAZIP_V4: &dyn public_ip::Resolver<'static> =
    &http::Resolver::new_static("http://ipv4.icanhazip.com", http::ExtractMethod::PlainText);
const HTTP_IDENT_ME_V4: &dyn public_ip::Resolver<'static> =
    &http::Resolver::new_static("http://v4.ident.me", http::ExtractMethod::PlainText);
const HTTP_CHECKIP_AMAZONAWS_COM: &dyn public_ip::Resolver<'static> = &http::Resolver::new_static(
    "http://checkip.amazonaws.com",
    http::ExtractMethod::PlainText,
);

/// Independent IPv4 providers across two protocols: three DNS-based
/// (OpenDNS, Google DNS, Akamai) and four HTTP-based (ipify,
/// whatismyipaddress, icanhazip, ident.me, AWS). public-ip's builtin `ALL`
/// only covers the first four of these.
const RESOLVERS: &dyn public_ip::Resolver<'static> = &&[
    dns::OPENDNS,
    dns::GOOGLE,
    DNS_AKAMAI_V4,
    http::HTTP_IPIFY_ORG,
    http::HTTP_WHATISMYIPADDRESS_COM,
    HTTP_ICANHAZIP_V4,
    HTTP_IDENT_ME_V4,
    HTTP_CHECKIP_AMAZONAWS_COM,
];

/// Queries all resolvers above and takes the address with the most votes,
/// requiring at least two agreeing answers. public_ip::addr_v4() alone would
/// return the first answer to arrive, which a single malicious resolver could
/// spoof.
async fn consensus_addr(version: Version) -> Option<IpAddr> {
    let answers: Vec<IpAddr> = public_ip::resolve(RESOLVERS, version)
        .filter_map(|result| async move { result.ok().map(|(addr, _)| addr) })
        .collect()
        .await;

    let mut votes: HashMap<IpAddr, usize> = HashMap::new();
    for addr in &answers {
        *votes.entry(*addr).or_default() += 1;
    }
    let (addr, count) = votes.into_iter().max_by_key(|(_, count)| *count)?;
    if count < 2 {
        tracing::warn!(
            ?version,
            ?answers,
            "no two resolvers agree on the public IP, not updating"
        );
        return None;
    }
    tracing::debug!(?version, %addr, agreeing = count, total = answers.len(), "public IP resolved by consensus");
    Some(addr)
}

/// Router-provided address if we got one, otherwise multi-resolver consensus.
pub async fn resolve_ipv4(hint: Option<Ipv4Addr>) -> Option<Ipv4Addr> {
    if hint.is_some() {
        return hint;
    }
    match consensus_addr(Version::V4).await? {
        IpAddr::V4(addr) => Some(addr),
        IpAddr::V6(_) => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_public_addresses() {
        let public = |s: &str| is_public_ip(&s.parse().unwrap());
        assert!(public("93.184.216.34"));
        assert!(public("2606:2800:220:1:248:1893:25c8:1946"));
        assert!(!public("192.168.1.1"));
        assert!(!public("100.64.0.1"));
        assert!(!public("::1"));
        assert!(!public("fe80::1"));
        assert!(!public("fd00::1"));
        assert!(!public("2001:db8::1"));
    }
}
