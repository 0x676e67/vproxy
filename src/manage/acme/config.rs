use std::{io, net::SocketAddr};

use clap::{Args, ValueEnum};
use serde::{Deserialize, Serialize};

/// ACME is opt-in for browser HTTPS. A saved plan records that choice by
/// including its settings, so the enable flag belongs only to the CLI.
#[derive(Args, Default)]
pub struct Options {
    /// Automatically obtain and renew the browser HTTPS certificate
    #[arg(long)]
    acme: bool,
    #[command(flatten)]
    plan: PlanOptions,
}

impl Options {
    pub(in crate::manage) fn into_plan(self) -> Option<PlanOptions> {
        self.acme.then_some(self.plan)
    }
}

/// The CLI and the offline plan use the same explicit choices. Contact emails
/// stay unprefixed until a runtime configuration is built.
#[derive(Args, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::manage) struct PlanOptions {
    /// Accept the selected CA's terms before account creation
    #[arg(long = "acme-accept-terms", requires = "acme")]
    accept_terms: bool,
    /// Use Let's Encrypt production instead of its untrusted staging CA
    #[arg(long = "acme-production", requires = "acme")]
    production: bool,
    /// Contact email (repeat at most four times)
    // The literal argv written into a plan separates flag/value. A valid email
    // local part can begin with '-', so serve must consume it as the value.
    #[arg(
        long = "acme-contact",
        value_name = "ACME_CONTACT",
        requires = "acme",
        allow_hyphen_values = true
    )]
    contacts: Vec<String>,
    /// Domain validation method. Public TCP 443 or TCP 80 must reach this node
    #[arg(
        long = "acme-challenge",
        value_name = "ACME_CHALLENGE",
        value_enum,
        default_value_t = Challenge::TlsAlpn01,
        requires = "acme"
    )]
    challenge: Challenge,
    /// Dedicated challenge-only HTTP bind, required with http-01
    #[arg(
        long = "acme-http-bind",
        value_name = "ACME_HTTP_BIND",
        requires = "acme"
    )]
    #[serde(deserialize_with = "Option::deserialize")]
    pub(in crate::manage) http_bind: Option<SocketAddr>,
}

/// Validation endpoints are separate from the authenticated management router.
#[derive(
    Clone, Copy, Debug, Default, Eq, PartialEq, ValueEnum, Serialize, Deserialize, utoipa::ToSchema,
)]
#[schema(as = AcmeChallenge)]
pub(in crate::manage) enum Challenge {
    #[default]
    #[value(name = "tls-alpn-01")]
    #[serde(rename = "tls-alpn-01")]
    TlsAlpn01,
    #[value(name = "http-01")]
    #[serde(rename = "http-01")]
    Http01,
}

/// One fixed browser DNS name and CA. This is not a general ACME directory or
/// wildcard interface; callers cannot make the server contact arbitrary URLs.
#[derive(Clone)]
pub(super) struct Config {
    pub(super) domain: String,
    pub(super) directory: String,
    pub(super) production: bool,
    pub(super) contacts: Vec<String>,
    pub(super) challenge: Challenge,
    pub(super) http_bind: Option<SocketAddr>,
}

impl Config {
    /// Select an existing cache without issuance consent or I/O. Only the same
    /// canonical DNS origin and fixed CA choices accepted by serve are allowed;
    /// this scope alone does not authorize account creation or CA requests.
    pub(super) fn offline_scope(origin: &str, production: bool) -> io::Result<Self> {
        super::super::api::PublicOrigin::parse(origin)?;
        let origin = url::Url::parse(origin).map_err(|_| input("invalid ACME origin"))?;
        let Some(url::Host::Domain(domain)) = origin.host() else {
            return Err(input("ACME requires a DNS name, not an IP address"));
        };
        validate_domain(domain)?;
        Ok(Self {
            domain: domain.to_owned(),
            directory: if production {
                instant_acme::LetsEncrypt::Production
            } else {
                instant_acme::LetsEncrypt::Staging
            }
            .url()
            .to_owned(),
            production,
            contacts: Vec::new(),
            challenge: Challenge::TlsAlpn01,
            http_bind: None,
        })
    }
}

impl PlanOptions {
    /// Validate CLI or saved choices without reading a cache, binding a socket
    /// or contacting a CA.
    pub(super) fn configure(&self, origin: &str) -> io::Result<Config> {
        if !self.accept_terms {
            return Err(input("ACME requires explicit --acme-accept-terms"));
        }
        let mut config = Config::offline_scope(origin, self.production)?;
        if self.contacts.len() > 4 {
            return Err(input("ACME accepts at most four contact emails"));
        }
        for contact in &self.contacts {
            if contact.len() > 254
                || !contact.is_ascii()
                || contact
                    .bytes()
                    .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
                || contact.contains([':', '?', '#', '/', '\\'])
            {
                return Err(input("invalid ACME contact email"));
            }
            let (local, host) = contact
                .split_once('@')
                .ok_or_else(|| input("invalid ACME contact email"))?;
            if local.is_empty() || local.len() > 64 || host.contains('@') {
                return Err(input("invalid ACME contact email"));
            }
            validate_domain(host)?;
            let value = format!("mailto:{contact}");
            if !config.contacts.contains(&value) {
                config.contacts.push(value);
            }
        }
        config.challenge = self.challenge;
        config.http_bind = match (self.challenge, self.http_bind) {
            (Challenge::Http01, Some(bind)) if bind.port() != 0 => Some(bind),
            (Challenge::TlsAlpn01, None) => None,
            _ => {
                return Err(input(
                    "http-01 requires --acme-http-bind; tls-alpn-01 must omit it",
                ));
            }
        };
        Ok(config)
    }

    /// Revalidate the serialized choices and emit distinct literal CLI arguments.
    /// A missing first leaf is not an error: actual cache validation and issuance
    /// belong to serve, after its process-author and listener gates.
    pub(in crate::manage) fn arguments(&self, origin: &str) -> io::Result<Vec<String>> {
        self.configure(origin)?;
        let mut arguments = vec!["--acme".to_owned(), "--acme-accept-terms".to_owned()];
        if self.production {
            arguments.push("--acme-production".to_owned());
        }
        for contact in &self.contacts {
            arguments.extend(["--acme-contact".to_owned(), contact.clone()]);
        }
        arguments.extend([
            "--acme-challenge".to_owned(),
            match self.challenge {
                Challenge::TlsAlpn01 => "tls-alpn-01",
                Challenge::Http01 => "http-01",
            }
            .to_owned(),
        ]);
        if let Some(bind) = self.http_bind {
            arguments.extend(["--acme-http-bind".to_owned(), bind.to_string()]);
        }
        Ok(arguments)
    }
}

/// Accept canonical ASCII DNS identifiers with at least two labels. Wildcards,
/// trailing dots and IP literals need different validation and are not inferred.
fn validate_domain(domain: &str) -> io::Result<()> {
    if domain.len() > 253
        || !domain.contains('.')
        || !domain.is_ascii()
        || domain.parse::<std::net::IpAddr>().is_ok()
        || domain.split('.').any(|label| {
            label.is_empty()
                || label.len() > 63
                || label.starts_with('-')
                || label.ends_with('-')
                || !label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    {
        return Err(input("ACME requires an explicit non-wildcard DNS name"));
    }
    Ok(())
}

fn input(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}
