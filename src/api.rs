use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};
use serde::{Deserialize, Serialize};

use crate::App;
use crate::auth::Session;
use crate::device;
use crate::storage::{Device, IpChange, Record, RecordInput, SyncRun};
use crate::sync::{self, SyncOutcome};

pub async fn me(Extension(session): Extension<Session>) -> Json<Session> {
    Json(session)
}

#[derive(Serialize)]
pub struct Config {
    device_url: Option<String>,
}

pub async fn config(State(app): State<App>) -> Json<Config> {
    Json(Config {
        device_url: app.device_public_url.clone(),
    })
}

fn database_error(error: sqlx::Error) -> Response {
    if let sqlx::Error::Database(db) = &error {
        if db.is_unique_violation() {
            return (StatusCode::CONFLICT, "record or provider ID already exists").into_response();
        }
        if db.is_check_violation() {
            return (StatusCode::UNPROCESSABLE_ENTITY, "invalid record").into_response();
        }
        if db.is_foreign_key_violation() {
            return (
                StatusCode::CONFLICT,
                "device does not exist or is still used by records",
            )
                .into_response();
        }
    }
    tracing::error!("database operation failed");
    StatusCode::INTERNAL_SERVER_ERROR.into_response()
}

fn invalid(message: &str) -> Response {
    (StatusCode::UNPROCESSABLE_ENTITY, message.to_string()).into_response()
}

fn valid_name(name: &str, owner: bool) -> bool {
    let labels: Vec<_> = name.split('.').collect();
    labels.len() >= 2
        && name.len() <= 253
        && labels.iter().enumerate().all(|(i, label)| {
            if owner && i == 0 && *label == "*" {
                return true;
            }
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label.bytes().all(|c| {
                    c.is_ascii_lowercase()
                        || c.is_ascii_digit()
                        || c == b'-'
                        || (owner && c == b'_')
                })
        })
}

pub(crate) fn validate(mut input: RecordInput) -> Result<RecordInput, &'static str> {
    input.fqdn = input.fqdn.trim().trim_end_matches('.').to_ascii_lowercase();
    input.record_type = input.record_type.to_ascii_uppercase();
    if input.record_type == "PTR"
        && let Ok(address) = input.fqdn.parse::<IpAddr>()
    {
        input.fqdn = reverse_name(address);
    }
    if !valid_name(&input.fqdn, true) {
        return Err("invalid FQDN");
    }
    if input
        .fqdn
        .split('.')
        .any(|label| label == "_acme-challenge")
    {
        return Err("ACME challenge records belong to cert-manager");
    }
    if input.ttl != 1 && !(60..=86400).contains(&input.ttl) {
        return Err("TTL must be 1 (automatic) or 60..86400");
    }
    let kind = input.record_type.as_str();
    if !matches!(
        kind,
        "A" | "AAAA" | "CAA" | "CNAME" | "MX" | "PTR" | "TXT" | "SRV" | "TLSA"
    ) {
        return Err("unsupported record type");
    }
    if kind == "PTR" && !input.fqdn.ends_with(".in-addr.arpa") && !input.fqdn.ends_with(".ip6.arpa")
    {
        return Err("PTR name must be an address or a reverse name");
    }
    if kind == "TLSA" && !valid_tlsa_name(&input.fqdn) {
        return Err("TLSA name must start with _port._tcp, _udp or _sctp");
    }
    if input.device_id.is_some() {
        if !matches!(kind, "A" | "AAAA") {
            return Err("only A and AAAA records can follow a device");
        }
        if input.value.is_some() {
            return Err("a record that follows a device cannot have a fixed value");
        }
    }
    if matches!(kind, "MX" | "SRV") {
        if !input.priority.is_some_and(|p| (0..=65535).contains(&p)) {
            return Err("priority must be 0..65535");
        }
    } else if input.priority.is_some() {
        return Err("priority only applies to MX and SRV");
    }
    if kind == "SRV" {
        if !input.port.is_some_and(|p| (0..=65535).contains(&p))
            || !input.weight.is_some_and(|p| (0..=65535).contains(&p))
        {
            return Err("SRV requires port and weight in 0..65535");
        }
    } else if input.port.is_some() || input.weight.is_some() {
        return Err("port and weight only apply to SRV");
    }
    if let Some(value) = &mut input.value {
        *value = match kind {
            "A" => value
                .trim()
                .parse::<Ipv4Addr>()
                .map_err(|_| "invalid IPv4")?
                .to_string(),
            "AAAA" => value
                .trim()
                .parse::<Ipv6Addr>()
                .map_err(|_| "invalid IPv6")?
                .to_string(),
            "MX" | "CNAME" | "PTR" | "SRV" => {
                let target = value.trim().trim_end_matches('.').to_ascii_lowercase();
                if (kind == "SRV" || (kind == "MX" && input.priority == Some(0)))
                    && value.trim() == "."
                {
                    ".".into()
                } else {
                    if !valid_name(&target, false) {
                        return Err("invalid target hostname");
                    }
                    target
                }
            }
            "CAA" => normalize_caa(value)?,
            "TLSA" => normalize_tlsa(value)?,
            "TXT" => {
                if value.len() > 2048 || value.contains(['\r', '\n', '\0']) {
                    return Err("invalid TXT value");
                }
                value.clone()
            }
            _ => unreachable!("record types are validated above"),
        };
    } else if kind != "A" && !(kind == "AAAA" && input.device_id.is_some()) {
        return Err("only A records, or AAAA records of a device, can be dynamic");
    }
    Ok(input)
}

fn normalize_caa(value: &str) -> Result<String, &'static str> {
    let mut parts = value.splitn(3, char::is_whitespace);
    let flags = parts.next().unwrap_or_default();
    let tag = parts.next().unwrap_or_default();
    let value = parts.next().unwrap_or_default();
    if !flags.bytes().all(|c| c.is_ascii_digit()) || flags.parse::<u8>().is_err() {
        return Err("CAA flags must be 0..255");
    }
    if tag.is_empty() || tag.len() > 15 || !tag.bytes().all(|c| c.is_ascii_alphanumeric()) {
        return Err("CAA tag must be 1 to 15 alphanumeric characters");
    }
    if value.is_empty() || value.contains(['\r', '\n', '\0']) {
        return Err("invalid CAA value");
    }
    Ok(format!("{flags} {tag} {value}"))
}

/// The in-addr.arpa or ip6.arpa name of an address (RFC 1035, RFC 3596).
fn reverse_name(address: IpAddr) -> String {
    match address {
        IpAddr::V4(v4) => {
            let [a, b, c, d] = v4.octets();
            format!("{d}.{c}.{b}.{a}.in-addr.arpa")
        }
        IpAddr::V6(v6) => {
            let mut labels: Vec<String> = v6
                .octets()
                .iter()
                .flat_map(|byte| [byte >> 4, byte & 0xf])
                .map(|nibble| format!("{nibble:x}"))
                .collect();
            labels.reverse();
            labels.push("ip6.arpa".into());
            labels.join(".")
        }
    }
}

/// `_<port>._<protocol>.<host>` (RFC 6698 section 3).
fn valid_tlsa_name(fqdn: &str) -> bool {
    let mut labels = fqdn.split('.');
    let port = labels.next().and_then(|label| label.strip_prefix('_'));
    let protocol = labels.next();
    port.is_some_and(|port| port.parse::<u16>().is_ok() && port.bytes().all(|c| c.is_ascii_digit()))
        && matches!(protocol, Some("_tcp" | "_udp" | "_sctp"))
        && labels.count() >= 2
}

/// `usage selector matching-type data`, the zone-file form of RFC 6698.
fn normalize_tlsa(value: &str) -> Result<String, &'static str> {
    let parts: Vec<_> = value.split_whitespace().collect();
    let [usage, selector, matching, data] = parts[..] else {
        return Err("TLSA needs usage, selector, matching type and data");
    };
    let field = |text: &str, max: u8| text.parse::<u8>().ok().filter(|v| *v <= max);
    let (Some(usage), Some(selector), Some(matching)) =
        (field(usage, 3), field(selector, 1), field(matching, 2))
    else {
        return Err("TLSA usage must be 0..3, selector 0..1, matching type 0..2");
    };
    let data = data.to_ascii_lowercase();
    let expected = match matching {
        1 => Some(64),
        2 => Some(128),
        _ => None,
    };
    if data.is_empty()
        || data.len() % 2 != 0
        || !data.bytes().all(|c| c.is_ascii_hexdigit())
        || expected.is_some_and(|len| data.len() != len)
    {
        return Err("TLSA data must be hex of the length its matching type needs");
    }
    Ok(format!("{usage} {selector} {matching} {data}"))
}

pub async fn list_records(State(app): State<App>) -> Result<Json<Vec<Record>>, Response> {
    app.storage.list().await.map(Json).map_err(database_error)
}

pub async fn create_record(
    State(app): State<App>,
    Json(input): Json<RecordInput>,
) -> Result<(StatusCode, Json<Record>), Response> {
    let input = validate(input).map_err(invalid)?;
    let record = {
        let _guard = app.syncer.mutation_lock.lock().await;
        app.storage.create(&input).await.map_err(database_error)?
    };
    app.syncer.trigger("record-created").await;
    Ok((StatusCode::CREATED, Json(record)))
}

pub async fn update_record(
    State(app): State<App>,
    Path(id): Path<i64>,
    Json(input): Json<RecordInput>,
) -> Result<Json<Record>, Response> {
    let input = validate(input).map_err(invalid)?;
    let record = {
        let _guard = app.syncer.mutation_lock.lock().await;
        let old = app
            .storage
            .get(id)
            .await
            .map_err(database_error)?
            .ok_or_else(|| StatusCode::NOT_FOUND.into_response())?;
        if old.fqdn != input.fqdn || old.record_type != input.record_type {
            return Err(invalid("name and type are immutable; create a new record"));
        }
        app.storage
            .update(id, &input)
            .await
            .map_err(database_error)?
            .ok_or_else(|| StatusCode::NOT_FOUND.into_response())?
    };
    app.syncer.trigger("record-updated").await;
    Ok(Json(record))
}

pub async fn delete_record(
    State(app): State<App>,
    Path(id): Path<i64>,
) -> Result<StatusCode, Response> {
    let _guard = app.syncer.mutation_lock.lock().await;
    sync::delete_record(&app.storage, &app.cloudflare, id)
        .await
        .map_err(|error| (StatusCode::CONFLICT, error).into_response())?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn sync_now(State(app): State<App>) -> Result<Json<SyncOutcome>, Response> {
    app.syncer
        .sync_now("manual", None)
        .await
        .map(Json)
        .ok_or_else(|| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

#[derive(Serialize)]
pub struct DeviceWithToken {
    #[serde(flatten)]
    device: Device,
    /// Shown only once; ddnser keeps just its hash.
    token: String,
}

pub async fn list_devices(State(app): State<App>) -> Result<Json<Vec<Device>>, Response> {
    app.storage
        .list_devices()
        .await
        .map(Json)
        .map_err(database_error)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceInput {
    name: String,
}

pub async fn create_device(
    State(app): State<App>,
    Json(input): Json<DeviceInput>,
) -> Result<(StatusCode, Json<DeviceWithToken>), Response> {
    let name = input.name.trim().to_ascii_lowercase();
    if !device::valid_device_name(&name) {
        return Err(invalid(
            "device name must be 1 to 63 characters of a-z, 0-9 and -",
        ));
    }
    let token = device::generate_token();
    let device = app
        .storage
        .create_device(&name, &device::hash_token(&token))
        .await
        .map_err(database_error)?;
    Ok((StatusCode::CREATED, Json(DeviceWithToken { device, token })))
}

/// Replaces the token; the old one stops working immediately.
pub async fn rotate_device_token(
    State(app): State<App>,
    Path(id): Path<i64>,
) -> Result<Json<DeviceWithToken>, Response> {
    let token = device::generate_token();
    let device = app
        .storage
        .set_device_token(id, &device::hash_token(&token))
        .await
        .map_err(database_error)?
        .ok_or_else(|| StatusCode::NOT_FOUND.into_response())?;
    Ok(Json(DeviceWithToken { device, token }))
}

pub async fn delete_device(
    State(app): State<App>,
    Path(id): Path<i64>,
) -> Result<StatusCode, Response> {
    let deleted = app
        .storage
        .delete_device(id)
        .await
        .map_err(database_error)?;
    if deleted {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(StatusCode::NOT_FOUND.into_response())
    }
}

#[derive(Serialize)]
pub struct Status {
    last_sync: Option<SyncRun>,
    sync_interval_secs: u64,
}

pub async fn status(State(app): State<App>) -> Json<Status> {
    let last_sync = match app.storage.latest_sync_run().await {
        Ok(run) => run,
        Err(error) => {
            tracing::error!(%error, "failed to read latest sync run");
            None
        }
    };
    Json(Status {
        last_sync,
        sync_interval_secs: app.sync_interval,
    })
}

pub async fn ip_history(State(app): State<App>) -> Result<Json<Vec<IpChange>>, Response> {
    app.storage
        .ip_history(20)
        .await
        .map(Json)
        .map_err(database_error)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn input() -> RecordInput {
        RecordInput {
            fqdn: "Home.Example.COM.".into(),
            record_type: "a".into(),
            value: None,
            ttl: 1,
            priority: None,
            weight: None,
            port: None,
            device_id: None,
        }
    }
    #[test]
    fn normalizes_names_and_accepts_dynamic_address() {
        let result = validate(input()).unwrap();
        assert_eq!(result.fqdn, "home.example.com");
        assert_eq!(result.record_type, "A");
    }
    #[test]
    fn dynamic_aaaa_needs_a_device() {
        let aaaa = RecordInput {
            record_type: "AAAA".into(),
            ..input()
        };
        assert!(validate(aaaa.clone()).is_err());
        let bound = RecordInput {
            device_id: Some(1),
            ..aaaa
        };
        assert!(validate(bound.clone()).is_ok());
        let fixed = RecordInput {
            value: Some("2001:db8::1".into()),
            ..bound
        };
        assert!(validate(fixed).is_err());
        let txt = RecordInput {
            record_type: "TXT".into(),
            device_id: Some(1),
            ..input()
        };
        assert!(validate(txt).is_err());
    }
    #[test]
    fn reserves_acme_challenge_records() {
        assert!(
            validate(RecordInput {
                fqdn: "_acme-challenge.example.com".into(),
                ..input()
            })
            .is_err()
        );
    }
    #[test]
    fn rejects_dynamic_mail_and_missing_srv_fields() {
        assert!(
            validate(RecordInput {
                record_type: "MX".into(),
                priority: Some(10),
                ..input()
            })
            .is_err()
        );
        assert!(
            validate(RecordInput {
                record_type: "SRV".into(),
                priority: Some(10),
                value: Some("sip.example.com".into()),
                ..input()
            })
            .is_err()
        );
    }
    #[test]
    fn validates_and_normalizes_caa() {
        let result = validate(RecordInput {
            record_type: "CAA".into(),
            value: Some("0 issue letsencrypt.org".into()),
            ..input()
        })
        .unwrap();
        assert_eq!(result.value.as_deref(), Some("0 issue letsencrypt.org"));
        assert!(
            validate(RecordInput {
                record_type: "CAA".into(),
                value: Some("256 issue example.com".into()),
                ..input()
            })
            .is_err()
        );
    }

    #[test]
    fn ptr_accepts_an_address_as_name() {
        let result = validate(RecordInput {
            fqdn: "2a02:16a:7601:10::11".into(),
            record_type: "PTR".into(),
            value: Some("Out.Example.com.".into()),
            ..input()
        })
        .unwrap();
        assert_eq!(
            result.fqdn,
            "1.1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.1.0.0.1.0.6.7.a.6.1.0.2.0.a.2.ip6.arpa"
        );
        assert_eq!(result.value.as_deref(), Some("out.example.com"));
        let v4 = validate(RecordInput {
            fqdn: "192.0.2.25".into(),
            record_type: "PTR".into(),
            value: Some("out.example.com".into()),
            ..input()
        })
        .unwrap();
        assert_eq!(v4.fqdn, "25.2.0.192.in-addr.arpa");
    }

    #[test]
    fn ptr_rejects_forward_names_and_dynamic_values() {
        let ptr = RecordInput {
            fqdn: "host.example.com".into(),
            record_type: "PTR".into(),
            value: Some("out.example.com".into()),
            ..input()
        };
        assert!(validate(ptr.clone()).is_err());
        assert!(
            validate(RecordInput {
                fqdn: "25.2.0.192.in-addr.arpa".into(),
                value: None,
                ..ptr
            })
            .is_err()
        );
    }

    #[test]
    fn validates_and_normalizes_tlsa() {
        let hash = "AB".repeat(32);
        let tlsa = RecordInput {
            fqdn: "_25._tcp.mail.example.com".into(),
            record_type: "TLSA".into(),
            value: Some(format!(" 3  1 1 {hash} ")),
            ..input()
        };
        let result = validate(tlsa.clone()).unwrap();
        assert_eq!(
            result.value.as_deref(),
            Some(format!("3 1 1 {}", "ab".repeat(32)).as_str())
        );
        for value in [
            format!("4 1 1 {hash}"),
            format!("3 2 1 {hash}"),
            format!("3 1 3 {hash}"),
            format!("3 1 2 {hash}"),
            "3 1 1 zz".into(),
            "3 1 1".into(),
        ] {
            assert!(
                validate(RecordInput {
                    value: Some(value),
                    ..tlsa.clone()
                })
                .is_err()
            );
        }
        for fqdn in [
            "mail.example.com",
            "_x._tcp.mail.example.com",
            "_25._foo.example.com",
        ] {
            assert!(
                validate(RecordInput {
                    fqdn: fqdn.into(),
                    ..tlsa.clone()
                })
                .is_err()
            );
        }
    }

    #[test]
    fn preserves_txt_case_and_whitespace() {
        let value = "  CaseSensitive  ";
        let result = validate(RecordInput {
            record_type: "TXT".into(),
            value: Some(value.into()),
            ..input()
        })
        .unwrap();
        assert_eq!(result.value.as_deref(), Some(value));
    }
}
