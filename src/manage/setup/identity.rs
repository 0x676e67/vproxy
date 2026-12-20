//! Fixed offline certificate profiles for browser HTTPS and node mTLS.
//!
//! CSR signatures prove possession of the requested key, not authorization for
//! a DNS name or node role. The caller separately selects the trusted request,
//! role, name and root fingerprints. Private PEM owners are zeroized; rcgen and
//! its provider retain their own key representations, so this is not a promise
//! that every upstream allocation or process-memory copy is erased.

use std::{io, net::IpAddr, sync::Arc, time::Duration};

use rcgen::{
    BasicConstraints, CertificateParams, CertificateSigningRequestParams, DistinguishedName,
    DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose,
    PKCS_ECDSA_P256_SHA256, PublicKeyData as _, SerialNumber,
};
use rustls::{
    RootCertStore,
    client::{verify_server_cert_signed_by_trust_anchor, verify_server_name},
    crypto::aws_lc_rs,
    server::{ParsedCertificate, WebPkiClientVerifier},
};
use rustls_pemfile::Item;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use sha2::{Digest as _, Sha256};
use time::OffsetDateTime;
use x509_cert::{
    Certificate, SubjectPublicKeyInfo,
    certificate::Version,
    der::{
        Decode, Encode, Reader, SliceReader, Tag, Tagged,
        asn1::{AnyRef, Ia5String, ObjectIdentifier, OctetString},
    },
    ext::{
        Extension,
        pkix::{SubjectAltName, name::GeneralName},
    },
    name::Name,
    request::CertReq,
};
use zeroize::Zeroizing;

const MAX_PUBLIC_PEM: usize = 16 * 1024;
const MAX_KEY_PEM: usize = 64 * 1024;
const SKEW: u64 = 300;
const CA_SECONDS: u64 = 1_825 * 86_400;
const LEAF_SECONDS: u64 = 90 * 86_400;
use x509_cert::der::oid::db::{
    rfc4519::COMMON_NAME,
    rfc5280::{
        ID_CE_AUTHORITY_KEY_IDENTIFIER as AKI, ID_CE_BASIC_CONSTRAINTS as BC,
        ID_CE_EXT_KEY_USAGE as EKU, ID_CE_KEY_USAGE as KU, ID_CE_SUBJECT_ALT_NAME as SAN,
        ID_CE_SUBJECT_KEY_IDENTIFIER as SKI,
    },
    rfc5912::{
        ECDSA_WITH_SHA_256 as ECDSA_SHA256, ID_EC_PUBLIC_KEY as EC_PUBLIC_KEY,
        ID_EXTENSION_REQ as EXTENSION_REQUEST, SECP_256_R_1 as P256,
    },
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Role {
    Admin,
    Node,
}

pub(super) struct Authority {
    pub(super) key_pem: Zeroizing<String>,
    pub(super) certificate_pem: String,
}

/// Only a self-signed root of the requested role can issue a request.
pub(super) struct Root {
    role: Role,
    der: CertificateDer<'static>,
    pub(super) spki: Vec<u8>,
    not_before: u64,
    not_after: u64,
}

/// The checked CSR, name and issuer travel together from validation to signing
/// or launch. A CSR proves key possession, never permission to own a DNS name.
pub(super) struct Request {
    pub(super) root: Root,
    canonical: String,
    pub(super) spki: Vec<u8>,
    parsed: CertificateSigningRequestParams,
}

/// Canonicalize one explicit ASCII DNS hostname or unbracketed IP address.
/// Wildcards, URLs, lists, zone IDs, trailing dots, whitespace and ambiguous
/// dotted numeric addresses are rejected; this does not resolve DNS or prove
/// control of the supplied name. DNS names use lowercase ASCII A-labels.
pub(super) fn name(input: &str) -> io::Result<String> {
    if let Ok(address) = input.parse::<IpAddr>() {
        return Ok(address.to_string());
    }
    if input.is_empty()
        || input.len() > 253
        || input
            .bytes()
            .all(|byte| byte.is_ascii_digit() || byte == b'.')
    {
        return Err(invalid());
    }
    for label in input.split('.') {
        if label.is_empty()
            || label.len() > 63
            || !label.starts_with(|character: char| character.is_ascii_alphanumeric())
            || !label.ends_with(|character: char| character.is_ascii_alphanumeric())
            || !label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        {
            return Err(invalid());
        }
    }
    let canonical = input.to_ascii_lowercase();
    ServerName::try_from(canonical.as_str()).map_err(|_| invalid())?;
    Ok(canonical)
}

/// Generate a fresh P-256 root with a five-year lifetime, CA:TRUE/pathLen:0
/// and only keyCertSign. `now` is Unix seconds; all date arithmetic is checked.
/// The caller creates separate Admin and Node roots and compares their SPKIs;
/// generating a root neither installs trust nor authorizes any peer.
pub(super) fn authority(role: Role, now: u64) -> io::Result<Authority> {
    let (not_before, not_after) = period(now, CA_SECONDS, None)?;
    let key = KeyPair::generate().map_err(|_| invalid())?;
    let mut params = CertificateParams::default();
    params.not_before = not_before;
    params.not_after = not_after;
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    params.serial_number = Some(serial()?);
    params.distinguished_name = distinguished(root_cn(role));
    let certificate = params.self_signed(&key).map_err(|_| invalid())?;
    let certificate_pem = certificate.pem();
    Ok(Authority {
        key_pem: Zeroizing::new(key.serialize_pem()),
        certificate_pem,
    })
}

/// The same PKCS#10 template is used at first installation and during recovery.
/// <https://www.rfc-editor.org/rfc/rfc2986.html#section-4>.
pub(super) fn request(
    role: Role,
    canonical: &str,
) -> io::Result<super::super::store::recovery::Identity> {
    super::super::recovery::new_identity(leaf_parameters(role, canonical)?)
}

impl Request {
    /// Issue from the local fixed-purpose template without copying the CSR's
    /// requested parameters. The issuer must cover the full leaf interval.
    pub(super) fn sign(&self, issuer_key: &str, now: u64) -> io::Result<String> {
        let key = checked_key(issuer_key, &self.root.spki)?;
        let (not_before, not_after) = period(now, LEAF_SECONDS, Some(&self.root))?;
        let mut params = leaf_parameters(self.root.role, &self.canonical)?;
        params.not_before = not_before;
        params.not_after = not_after;
        params.serial_number = Some(serial()?);
        params.use_authority_key_identifier_extension = true;
        let issuer = Issuer::from_ca_cert_der(&self.root.der, key).map_err(|_| invalid())?;
        let certificate = params
            .signed_by(&self.parsed.public_key, &issuer)
            .map_err(|_| invalid())?;
        Ok(certificate.pem())
    }

    /// Verify the exact signed leaf, its reference name and both node usages.
    pub(super) fn verify(&self, pem: &str, now: u64) -> io::Result<()> {
        checked_leaf(
            self.root.role,
            &self.canonical,
            &self.root,
            pem,
            &self.spki,
            now,
        )
    }
}

/// WebPKI treats a configured root as a trust anchor. Check its intended role,
/// signature, CA constraints and lifetime before using it as an issuer.
/// <https://www.rfc-editor.org/rfc/rfc5280.html#section-6.1>.
pub(super) fn checked_root(role: Role, pem: &str, now: u64) -> io::Result<Root> {
    let der = certificate_der(pem)?;
    let certificate = parsed_certificate(&der)?;
    let tbs = certificate.tbs_certificate();
    let spki = tbs
        .subject_public_key_info()
        .to_der()
        .map_err(|_| invalid())?;
    let (not_before, not_after) = validity(&certificate, now, CA_SECONDS)?;
    if tbs.subject() != tbs.issuer() {
        return Err(invalid());
    }
    subject(tbs.subject(), root_cn(role))?;
    let expected = vec![
        expected(KU, true, vec![0x03, 0x02, 0x02, 0x04])?,
        expected(
            BC,
            true,
            vec![0x30, 0x06, 0x01, 0x01, 0xff, 0x02, 0x01, 0x00],
        )?,
        expected(SKI, false, key_identifier(&spki))?,
    ];
    extensions(tbs.extensions().map_or(&[][..], Vec::as_slice), &expected)?;
    // Verify the original signed bytes, without re-encoding validity times.
    let envelope = AnyRef::from_der(der.as_ref()).map_err(|_| invalid())?;
    let signed = SliceReader::new(envelope.value())
        .and_then(|mut reader| reader.tlv_bytes())
        .map_err(|_| invalid())?;
    ::aws_lc_rs::signature::UnparsedPublicKey::new(
        &::aws_lc_rs::signature::ECDSA_P256_SHA256_ASN1,
        tbs.subject_public_key_info()
            .subject_public_key
            .as_bytes()
            .ok_or_else(invalid)?,
    )
    .verify(
        signed,
        certificate.signature().as_bytes().ok_or_else(invalid)?,
    )
    .map_err(|_| invalid())?;
    Ok(Root {
        role,
        der,
        spki,
        not_before,
        not_after,
    })
}

/// Retain the parsed public key for signing. Check the complete CSR first,
/// including attributes that a convenience parser may omit or coalesce.
pub(super) fn checked_request(root: Root, canonical: String, pem: &str) -> io::Result<Request> {
    let role = root.role;
    let Item::Csr(der) = single_pem(pem, "CERTIFICATE REQUEST", MAX_PUBLIC_PEM)? else {
        return Err(invalid());
    };
    // The typed DER decoder consumes every sequence/SET value, including the
    // full signed envelope. No reconstruction or second ASN.1 encoder is needed.
    // https://www.rfc-editor.org/rfc/rfc2986.html#section-4
    let csr = CertReq::from_der(der.as_ref()).map_err(|_| invalid())?;
    if csr.algorithm.oid != ECDSA_SHA256
        || csr.algorithm.parameters.is_some()
        || csr.signature.unused_bits() != 0
        || csr.info.attributes.len() != 1
    {
        return Err(invalid());
    }
    subject(&csr.info.subject, leaf_cn(role))?;
    supported_spki(&csr.info.public_key)?;
    let attribute = csr.info.attributes.get(0).ok_or_else(invalid)?;
    if attribute.oid != EXTENSION_REQUEST || attribute.values.len() != 1 {
        return Err(invalid());
    }
    let value = attribute.values.get(0).ok_or_else(invalid)?;
    let requested: Vec<Extension> = value.decode_as().map_err(|_| invalid())?;
    if requested != leaf_extensions(role, &canonical, None, None)?
        || requested.to_der().map_err(|_| invalid())? != value.to_der().map_err(|_| invalid())?
    {
        return Err(invalid());
    }
    let spki = csr.info.public_key.to_der().map_err(|_| invalid())?;
    // Rcgen verifies proof of possession over the original signed request before
    // exposing its signing input. The complete typed parse above bounds its view.
    let parsed = CertificateSigningRequestParams::from_der(&der).map_err(|_| invalid())?;
    if parsed.public_key.subject_public_key_info() != spki {
        return Err(invalid());
    }
    Ok(Request {
        root,
        canonical,
        spki,
        parsed,
    })
}

fn checked_leaf(
    role: Role,
    canonical: &str,
    root: &Root,
    pem: &str,
    spki: &[u8],
    now: u64,
) -> io::Result<()> {
    let der = certificate_der(pem)?;
    let certificate = parsed_certificate(&der)?;
    let (not_before, not_after) = validity(&certificate, now, LEAF_SECONDS)?;
    if certificate
        .tbs_certificate()
        .subject_public_key_info()
        .to_der()
        .map_err(|_| invalid())?
        != spki
        || not_before < root.not_before
        || not_after > root.not_after
    {
        return Err(invalid());
    }
    subject(certificate.tbs_certificate().subject(), leaf_cn(role))?;
    extensions(
        certificate
            .tbs_certificate()
            .extensions()
            .map_or(&[][..], Vec::as_slice),
        &leaf_extensions(role, canonical, Some(spki), Some(&root.spki))?,
    )?;
    let mut roots = RootCertStore::empty();
    roots.add(root.der.clone()).map_err(|_| invalid())?;
    let roots = Arc::new(roots);
    let provider = Arc::new(aws_lc_rs::default_provider());
    let parsed = ParsedCertificate::try_from(&der).map_err(|_| invalid())?;
    let time = UnixTime::since_unix_epoch(Duration::from_secs(now));
    verify_server_cert_signed_by_trust_anchor(
        &parsed,
        &roots,
        &[],
        time,
        provider.signature_verification_algorithms.all,
    )
    .map_err(|_| invalid())?;
    let reference = ServerName::try_from(canonical).map_err(|_| invalid())?;
    verify_server_name(&parsed, &reference).map_err(|_| invalid())?;
    if role == Role::Node {
        let verifier = WebPkiClientVerifier::builder_with_provider(roots, provider)
            .build()
            .map_err(|_| invalid())?;
        verifier
            .verify_client_cert(&der, &[], time)
            .map_err(|_| invalid())?;
    }
    Ok(())
}

fn parsed_certificate(der: &CertificateDer<'_>) -> io::Result<Certificate> {
    let certificate = Certificate::from_der(der.as_ref()).map_err(|_| invalid())?;
    let tbs = certificate.tbs_certificate();
    if tbs.version() != Version::V3
        || certificate.signature_algorithm().oid != ECDSA_SHA256
        || certificate.signature_algorithm().parameters.is_some()
        || certificate.signature().unused_bits() != 0
        || tbs.signature() != certificate.signature_algorithm()
    {
        return Err(invalid());
    }
    supported_spki(tbs.subject_public_key_info())?;
    let serial = tbs.serial_number().as_bytes();
    // The certificate library also accepts negative and zero serial numbers.
    if serial.len() > 20
        || serial.first().is_some_and(|byte| byte & 0x80 != 0)
        || serial.iter().all(|byte| *byte == 0)
    {
        return Err(invalid());
    }
    Ok(certificate)
}

fn supported_spki(spki: &SubjectPublicKeyInfo) -> io::Result<()> {
    let key = spki.subject_public_key.as_bytes().ok_or_else(invalid)?;
    if spki.algorithm.oid != EC_PUBLIC_KEY
        || spki
            .algorithm
            .parameters
            .as_ref()
            .and_then(|parameter| parameter.decode_as::<ObjectIdentifier>().ok())
            .is_none_or(|oid| oid != P256)
        || key.len() != 65
        || key.first() != Some(&4)
    {
        return Err(invalid());
    }
    Ok(())
}

/// Compare full DER SubjectPublicKeyInfo to bind the algorithm and curve
/// as well as the public point.
/// <https://www.rfc-editor.org/rfc/rfc5280.html#section-4.1.2.7>.
pub(super) fn checked_key(pem: &str, expected: &[u8]) -> io::Result<KeyPair> {
    let Item::Pkcs8Key(key) = single_pem(pem, "PRIVATE KEY", MAX_KEY_PEM)? else {
        return Err(invalid());
    };
    let key = Zeroizing::new(PrivateKeyDer::Pkcs8(key));
    let parsed = KeyPair::try_from(&*key).map_err(|_| invalid())?;
    if parsed.algorithm() != &PKCS_ECDSA_P256_SHA256 || parsed.subject_public_key_info() != expected
    {
        return Err(invalid());
    }
    Ok(parsed)
}

/// A detached signed response can only be checked for one complete leaf.
/// The receiving node verifies the request, key, chain and origin together.
pub(super) fn check_certificate(pem: &str) -> io::Result<()> {
    parsed_certificate(&certificate_der(pem)?).map(|_| ())
}

fn certificate_der(pem: &str) -> io::Result<CertificateDer<'static>> {
    let Item::X509Certificate(der) = single_pem(pem, "CERTIFICATE", MAX_PUBLIC_PEM)? else {
        return Err(invalid());
    };
    Ok(der)
}

fn single_pem(pem: &str, label: &str, bound: usize) -> io::Result<Item> {
    if pem.len() > bound {
        return Err(invalid());
    }
    let text = pem.trim_matches(|character: char| character.is_ascii_whitespace());
    let header = format!("-----BEGIN {label}-----");
    let footer = format!("-----END {label}-----");
    let body = text
        .strip_prefix(&header)
        .and_then(|body| body.strip_suffix(&footer))
        .ok_or_else(invalid)?;
    if body.is_empty()
        || !body.bytes().all(|byte| {
            byte.is_ascii_alphanumeric()
                || matches!(byte, b'+' | b'/' | b'=' | b'\r' | b'\n' | b' ' | b'\t')
        })
    {
        return Err(invalid());
    }
    let mut bytes = text.as_bytes();
    let mut items = rustls_pemfile::read_all(&mut bytes);
    let item = items
        .next()
        .transpose()
        .map_err(|_| invalid())?
        .ok_or_else(invalid)?;
    if items.next().is_some() {
        return Err(invalid());
    }
    Ok(item)
}

pub(super) fn leaf_parameters(role: Role, canonical: &str) -> io::Result<CertificateParams> {
    let mut params = CertificateParams::new(vec![canonical.to_owned()]).map_err(|_| invalid())?;
    params.distinguished_name = distinguished(leaf_cn(role));
    params.is_ca = IsCa::ExplicitNoCa;
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = match role {
        Role::Admin => vec![ExtendedKeyUsagePurpose::ServerAuth],
        Role::Node => vec![
            ExtendedKeyUsagePurpose::ServerAuth,
            ExtendedKeyUsagePurpose::ClientAuth,
        ],
    };
    Ok(params)
}

fn expected(oid: ObjectIdentifier, critical: bool, value: Vec<u8>) -> io::Result<Extension> {
    Ok(Extension {
        extn_id: oid,
        critical,
        extn_value: OctetString::new(value).map_err(|_| invalid())?,
    })
}

fn extensions(actual: &[Extension], expected: &[Extension]) -> io::Result<()> {
    if actual.len() != expected.len()
        || expected
            .iter()
            .any(|wanted| actual.iter().filter(|actual| *actual == wanted).count() != 1)
    {
        return Err(invalid());
    }
    Ok(())
}

fn leaf_extensions(
    role: Role,
    canonical: &str,
    spki: Option<&[u8]>,
    issuer: Option<&[u8]>,
) -> io::Result<Vec<Extension>> {
    // Exact DER for this narrow profile also rejects duplicate EKU values and
    // trailing data inside extnValue that parsed convenience views can hide.
    let mut eku = vec![
        0x30, 0x0a, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01,
    ];
    if role == Role::Node {
        eku[1] = 0x14;
        eku.extend_from_slice(&[0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02]);
    }
    let general_name = match canonical.parse::<IpAddr>() {
        Ok(IpAddr::V4(address)) => {
            GeneralName::IpAddress(OctetString::new(address.octets()).map_err(|_| invalid())?)
        }
        Ok(IpAddr::V6(address)) => {
            GeneralName::IpAddress(OctetString::new(address.octets()).map_err(|_| invalid())?)
        }
        Err(_) => GeneralName::DnsName(Ia5String::new(canonical).map_err(|_| invalid())?),
    };
    let san = SubjectAltName(vec![general_name])
        .to_der()
        .map_err(|_| invalid())?;
    let mut values = vec![
        // Rcgen's PKCS#10 writer orders KU before SAN. Keep the retained CSR
        // template order; certificate extension order remains independent.
        expected(KU, true, vec![0x03, 0x02, 0x07, 0x80])?,
        expected(SAN, false, san)?,
        expected(EKU, false, eku)?,
        expected(BC, true, vec![0x30, 0x00])?,
    ];
    if let Some(spki) = spki {
        values.push(expected(SKI, false, key_identifier(spki))?);
    }
    if let Some(issuer) = issuer {
        let mut value = vec![0x30, 0x16, 0x80, 0x14];
        value.extend_from_slice(&Sha256::digest(issuer)[..20]);
        values.push(expected(AKI, false, value)?);
    }
    Ok(values)
}

fn key_identifier(spki: &[u8]) -> Vec<u8> {
    let mut result = vec![0x04, 0x14];
    result.extend_from_slice(&Sha256::digest(spki)[..20]);
    result
}

fn subject(actual: &Name, expected: &str) -> io::Result<()> {
    let mut attributes = actual.iter();
    let attribute = attributes.next().ok_or_else(invalid)?;
    if attributes.next().is_some()
        || attribute.oid != COMMON_NAME
        || !matches!(
            attribute.value.tag(),
            Tag::NumericString | Tag::PrintableString | Tag::Utf8String | Tag::Ia5String
        )
        || attribute.value.value() != expected.as_bytes()
    {
        return Err(invalid());
    }
    Ok(())
}

fn distinguished(cn: &str) -> DistinguishedName {
    let mut name = DistinguishedName::new();
    name.push(DnType::CommonName, cn);
    name
}

fn root_cn(role: Role) -> &'static str {
    match role {
        Role::Admin => "vproxy administrator root",
        Role::Node => "vproxy node root",
    }
}
fn leaf_cn(role: Role) -> &'static str {
    match role {
        Role::Admin => "vproxy administrator HTTPS",
        Role::Node => "vproxy node",
    }
}

fn period(
    now: u64,
    lifetime: u64,
    issuer: Option<&Root>,
) -> io::Result<(OffsetDateTime, OffsetDateTime)> {
    let mut start = now.saturating_sub(SKEW);
    let end = now.checked_add(lifetime).ok_or_else(invalid)?;
    if let Some(root) = issuer {
        // Backdating absorbs small clock shifts, but cannot predate the issuer.
        start = start.max(root.not_before);
        if end > root.not_after {
            return Err(invalid());
        }
    }
    let time = |seconds: u64| {
        let seconds = i64::try_from(seconds).map_err(|_| invalid())?;
        OffsetDateTime::from_unix_timestamp(seconds).map_err(|_| invalid())
    };
    Ok((time(start)?, time(end)?))
}

fn validity(certificate: &Certificate, now: u64, lifetime: u64) -> io::Result<(u64, u64)> {
    let validity = certificate.tbs_certificate().validity();
    let start = validity.not_before.to_unix_duration().as_secs();
    let end = validity.not_after.to_unix_duration().as_secs();
    if start > now
        || end <= now
        || end.checked_sub(start).ok_or_else(invalid)?
            > lifetime.checked_add(SKEW).ok_or_else(invalid)?
    {
        return Err(invalid());
    }
    Ok((start, end))
}

fn serial() -> io::Result<SerialNumber> {
    // Independent random serials avoid rcgen's public-key-derived default,
    // which would reuse an issuer/serial pair when the same key is renewed.
    // RFC 5280 §4.1.2.2 requires positive issuer-unique values <=20 octets.
    // <https://www.rfc-editor.org/rfc/rfc5280.html#section-4.1.2.2>.
    let mut bytes = [0; 16];
    getrandom::fill(&mut bytes).map_err(|_| invalid())?;
    bytes[0] &= 0x7f;
    if bytes.iter().all(|byte| *byte == 0) {
        return Err(invalid());
    }
    Ok(SerialNumber::from_slice(&bytes))
}

fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "offline setup identity is invalid or does not match its fixed profile",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    use rcgen::{CustomExtension, PKCS_ECDSA_P384_SHA384, SanType};

    const NOW: u64 = 1_792_454_400;

    fn csr(params: &CertificateParams, key: &KeyPair) -> io::Result<String> {
        params
            .serialize_request(key)
            .and_then(|request| request.pem())
            .map_err(|_| invalid())
    }

    #[test]
    fn both_profiles_complete_without_distributing_private_keys_or_trust() -> io::Result<()> {
        // A freshly created issuer may be one second ahead of the signing clock.
        for (role, name, issued) in [
            (Role::Admin, "127.0.0.1", NOW),
            (Role::Node, "node.example", NOW - 1),
        ] {
            let ca = authority(role, NOW)?;
            let root = checked_root(role, &ca.certificate_pem, issued)?;
            let generated = request(role, name)?;
            let checked = checked_request(root, name.to_owned(), &generated.request_pem)?;
            checked_key(&generated.key_pem, &checked.spki)?;
            assert!(checked_key(&ca.key_pem, &checked.spki).is_err());
            let certificate = checked.sign(&ca.key_pem, issued)?;
            checked.verify(&certificate, issued)?;
            let der = certificate_der(&certificate)?;
            let validity = *parsed_certificate(&der)?.tbs_certificate().validity();
            assert_eq!(validity.not_before.to_unix_duration().as_secs(), NOW - SKEW);
            assert_eq!(
                validity.not_after.to_unix_duration().as_secs(),
                issued + LEAF_SECONDS
            );
        }
        Ok(())
    }

    #[test]
    fn validly_signed_csrs_cannot_escalate_extensions_or_ca_status() -> io::Result<()> {
        let key = KeyPair::generate().map_err(|_| invalid())?;
        let ca = authority(Role::Node, NOW)?;
        let inspect = |pem: &str| {
            checked_request(
                checked_root(Role::Node, &ca.certificate_pem, NOW)?,
                "node.example".into(),
                pem,
            )
        };
        for change in 0..6 {
            let mut params = leaf_parameters(Role::Node, "node.example")?;
            match change {
                0 => params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0)),
                1 => params.key_usages.push(KeyUsagePurpose::KeyCertSign),
                2 => params
                    .extended_key_usages
                    .push(ExtendedKeyUsagePurpose::Any),
                3 => params.subject_alt_names.push(SanType::DnsName(
                    "other.example".try_into().map_err(|_| invalid())?,
                )),
                4 => params
                    .custom_extensions
                    .push(CustomExtension::from_oid_content(
                        &[1, 2, 3, 4],
                        vec![0x30, 0],
                    )),
                _ => params
                    .custom_extensions
                    .push(CustomExtension::from_oid_content(
                        &[2, 5, 29, 17],
                        b"\x30\x0f\x82\x0dother.example".to_vec(),
                    )),
            }
            assert!(
                inspect(&csr(&params, &key)?).is_err(),
                "accepted escalation {change}"
            );
        }
        let p384 = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).map_err(|_| invalid())?;
        assert!(inspect(&csr(&leaf_parameters(Role::Node, "node.example")?, &p384)?).is_err());
        Ok(())
    }
}
