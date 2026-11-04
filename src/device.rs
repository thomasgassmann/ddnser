use std::fmt::Write;
use std::net::{IpAddr, SocketAddr};

use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderMap, HeaderName, StatusCode};
use axum::response::{IntoResponse, Response};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::App;
use crate::ip;
use crate::storage::Device;
use crate::webhook;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut out, byte| {
        let _ = write!(out, "{byte:02x}");
        out
    })
}

/// 256 random bits; only the hash is stored, so the token is shown once.
pub fn generate_token() -> String {
    let mut bytes = [0u8; 32];
    rand::fill(&mut bytes);
    hex(&bytes)
}

/// A plain SHA-256 is enough because the token is random, not a password.
pub fn hash_token(token: &str) -> String {
    hex(&Sha256::digest(token.as_bytes()))
}

fn token_matches(device: &Device, token: &str) -> bool {
    hash_token(token)
        .as_bytes()
        .ct_eq(device.token_hash.as_bytes())
        .into()
}

pub fn valid_device_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 63
        && !name.starts_with('-')
        && !name.ends_with('-')
        && name
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
}

/// The address the device connected from. Behind a reverse proxy, the last
/// entry of `header` is the one the proxy itself saw; earlier entries are
/// client-controlled and ignored.
fn client_ip(headers: &HeaderMap, peer: SocketAddr, header: Option<&HeaderName>) -> Option<IpAddr> {
    let ip = match header {
        Some(name) => headers
            .get(name)?
            .to_str()
            .ok()?
            .rsplit(',')
            .next()?
            .trim()
            .parse()
            .ok()?,
        None => peer.ip(),
    };
    Some(ip.to_canonical())
}

/// dyndns2-style update endpoint for devices on other networks. The username
/// is the device name and the password its token. The address that gets
/// registered is the one the request came from, never a client-supplied one.
pub async fn nic_update(
    State(app): State<App>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    let Some((name, token)) = webhook::basic_auth(&headers) else {
        tracing::warn!(%peer, "device update rejected: no Basic credentials");
        return (StatusCode::UNAUTHORIZED, "badauth").into_response();
    };
    let device = match app.storage.device_by_name(&name).await {
        Ok(device) => device,
        Err(error) => {
            tracing::error!(%error, "device lookup failed");
            return (StatusCode::INTERNAL_SERVER_ERROR, "911").into_response();
        }
    };
    let Some(device) = device.filter(|device| token_matches(device, &token)) else {
        tracing::warn!(%peer, device = %name, "device update rejected: bad credentials");
        return (StatusCode::UNAUTHORIZED, "badauth").into_response();
    };

    let Some(ip) =
        client_ip(&headers, peer, app.device_ip_header.as_ref()).filter(ip::is_public_ip)
    else {
        tracing::warn!(%peer, device = %name, "device update rejected: no public source address");
        return (StatusCode::BAD_REQUEST, "badip").into_response();
    };

    let changed =
        device.address(if ip.is_ipv4() { "A" } else { "AAAA" }) != Some(ip.to_string().as_str());
    if let Err(error) = app.storage.set_device_address(device.id, ip).await {
        tracing::error!(%error, device = %name, "could not store device address");
        return (StatusCode::INTERNAL_SERVER_ERROR, "911").into_response();
    }

    // Like the router webhook, every authenticated call reconciles: it also
    // retries a sync that failed earlier, and it only reads from Cloudflare
    // when nothing changed.
    let ok = app
        .syncer
        .sync_device(device.id)
        .await
        .is_some_and(|outcome| outcome.ok());
    if !ok {
        tracing::warn!(device = %name, %ip, "device sync had errors, replying 911");
        return (StatusCode::INTERNAL_SERVER_ERROR, "911").into_response();
    }
    let status = if changed { "good" } else { "nochg" };
    tracing::info!(%peer, device = %name, %ip, status, "device update done");
    format!("{status} {ip}").into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn peer() -> SocketAddr {
        "203.0.113.9:4000".parse().unwrap()
    }

    #[test]
    fn tokens_are_random_and_verifiable() {
        let token = generate_token();
        assert_eq!(token.len(), 64);
        assert_ne!(token, generate_token());
        let device = Device {
            id: 1,
            name: "box".into(),
            token_hash: hash_token(&token),
            ipv4: None,
            ipv6: None,
            last_seen_at: None,
            created_at: chrono::Utc::now(),
        };
        assert!(token_matches(&device, &token));
        assert!(!token_matches(&device, "wrong"));
    }

    #[test]
    fn validates_device_names() {
        assert!(valid_device_name("home-nas1"));
        assert!(!valid_device_name(""));
        assert!(!valid_device_name("Home"));
        assert!(!valid_device_name("a:b"));
        assert!(!valid_device_name("-a"));
    }

    #[test]
    fn uses_the_socket_address_without_a_proxy_header() {
        let mut headers = HeaderMap::new();
        headers.insert("x-forwarded-for", "198.51.100.7".parse().unwrap());
        assert_eq!(
            client_ip(&headers, peer(), None),
            Some("203.0.113.9".parse().unwrap())
        );
    }

    #[test]
    fn trusts_only_the_last_forwarded_entry() {
        let name = HeaderName::from_static("x-forwarded-for");
        let mut headers = HeaderMap::new();
        headers.insert(&name, "10.0.0.1, 2606:4700::1".parse().unwrap());
        assert_eq!(
            client_ip(&headers, peer(), Some(&name)),
            Some("2606:4700::1".parse().unwrap())
        );
        assert_eq!(client_ip(&HeaderMap::new(), peer(), Some(&name)), None);
    }

    #[test]
    fn unwraps_ipv4_mapped_addresses() {
        let mapped: SocketAddr = "[::ffff:203.0.113.9]:4000".parse().unwrap();
        assert_eq!(
            client_ip(&HeaderMap::new(), mapped, None),
            Some("203.0.113.9".parse().unwrap())
        );
    }
}
