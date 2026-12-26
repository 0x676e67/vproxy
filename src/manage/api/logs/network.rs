//! Explicit single-address lookups. Journal reads never contact RIPEstat.

use super::*;
use crate::manage::notifications::transport;
use http_body_util::{BodyExt, Limited};

#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(in crate::manage::api) struct NetworkLookup {
    /// A single public IPv4 or IPv6 address to send to RIPEstat.
    #[schema(value_type = String)]
    source_ip: IpAddr,
}

#[derive(Deserialize, Serialize, utoipa::ToSchema)]
struct NetworkOrigin {
    asn: u32,
    /// ASN holder reported by RIPEstat, when available.
    #[schema(required)]
    holder: Option<String>,
}

#[derive(Serialize, utoipa::ToSchema)]
pub(in crate::manage::api) struct SourceNetwork {
    /// Covering prefix, or null when RIPEstat reports no announcement.
    #[schema(required)]
    prefix: Option<String>,
    asns: Vec<NetworkOrigin>,
}

#[utoipa::path(
    post, path = "/api/v1/logs/access/network", tag = "Operations",
    summary = "Look up one public source IP with RIPEstat",
    description = "Sends the supplied IP to RIPEstat for the latest visible routing prefix and origin ASNs. Request only after explicit confirmation. The ASN holder does not identify the visitor. No history or lookup results are stored.",
    extensions(("x-vproxy-max-query-bytes" = json!(0))),
    request_body = NetworkLookup,
    responses(
        (status = 200, description = "Current prefix and origins. No announcement gives a null prefix and empty asns.", body = SourceNetwork),
        (status = 400, description = "non_public_source for a local or special-purpose IP. No external query is made.", body = ErrorBody),
        (status = 503, description = "source_network_unavailable if RIPEstat cannot supply a valid response.", body = ErrorBody)
    )
)]
pub(in crate::manage::api) async fn source_network(
    _: NoQuery,
    body::Json(input): body::Json<NetworkLookup>,
) -> Result<Json<SourceNetwork>, ApiError> {
    if !transport::public(input.source_ip) {
        return Err(ApiError::new(StatusCode::BAD_REQUEST, "non_public_source"));
    }
    timeout(Duration::from_secs(5), lookup(input.source_ip))
        .await
        .ok()
        .flatten()
        .map(Json)
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "source_network_unavailable",
            )
        })
}

async fn lookup(ip: IpAddr) -> Option<SourceNetwork> {
    // The service name is fixed. Only the query value comes from the caller.
    let response = transport::https_builder()?
        .build()
        .ok()?
        .get("https://stat.ripe.net/data/prefix-overview/data.json")
        .query(&[("resource", ip)])
        .send()
        .await
        .ok()?;
    if response.status() != StatusCode::OK {
        return None;
    }
    let body = http::Response::<reqwest::Body>::from(response).into_body();
    let bytes = Limited::new(body, 16 * 1024)
        .collect()
        .await
        .ok()?
        .to_bytes();
    overview(ip, &bytes)
}

// https://stat.ripe.net/docs/data-api/api-endpoints/prefix-overview.html
fn overview(ip: IpAddr, bytes: &[u8]) -> Option<SourceNetwork> {
    #[derive(Deserialize)]
    struct Overview {
        status: String,
        data: Prefix,
    }
    #[derive(Deserialize)]
    struct Prefix {
        resource: String,
        announced: bool,
        asns: Vec<NetworkOrigin>,
    }
    let Overview { status, data } = serde_json::from_slice(bytes).ok()?;
    if status != "ok" || data.announced == data.asns.is_empty() {
        return None;
    }
    // For an unannounced address the resource can be the original query.
    if data.announced && !data.resource.parse::<cidr::IpCidr>().ok()?.contains(&ip) {
        return None;
    }
    Some(SourceNetwork {
        prefix: data.announced.then_some(data.resource),
        asns: data.asns,
    })
}

#[test]
fn overview_keeps_multiple_origins_and_distinguishes_no_route_from_unrelated_data() {
    let ip = "2001:db8::1".parse().unwrap();
    let announced = br#"{"status":"ok","data":{"resource":"2001:db8::/32","announced":true,
        "asns":[{"asn":64496,"holder":"Example"},{"asn":64497,"holder":null}]}}"#;
    let result = overview(ip, announced).unwrap();
    assert_eq!(result.prefix.as_deref(), Some("2001:db8::/32"));
    assert_eq!(result.asns.len(), 2);
    assert_eq!(result.asns[1].asn, 64497);
    assert!(overview("192.0.2.1".parse().unwrap(), announced).is_none());
    let absent =
        br#"{"status":"ok","data":{"resource":"2001:db8::1/128","announced":false,"asns":[]}}"#;
    assert!(overview(ip, absent).unwrap().prefix.is_none());
}
