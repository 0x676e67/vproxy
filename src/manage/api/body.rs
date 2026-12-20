//! Decode the same bounded JSON objects for typed handlers and deferred reads.

use axum::{
    body::to_bytes,
    extract::{FromRequest, Request},
    http::StatusCode,
};
use serde::de::DeserializeOwned;
use tokio::time::timeout;

use super::{ApiError, JSON_TIMEOUT, MAX_JSON_BYTES};

/// Ordinary writes extract their body last, after path and query checks.
/// Login and node-scoped commands inspect the request before choosing a decoder.
pub(super) struct Json<T, const LIMIT: usize = MAX_JSON_BYTES>(pub T);

impl<S: Sync, T: DeserializeOwned, const LIMIT: usize> FromRequest<S> for Json<T, LIMIT> {
    type Rejection = ApiError;

    async fn from_request(request: Request, _: &S) -> Result<Self, ApiError> {
        json_with_limit(request, LIMIT).await.map(Self)
    }
}

/// Consume a bounded JSON object within a body deadline. Body I/O failures are
/// distinct from size and syntax errors; no rejection exposes parser internals.
pub(in crate::manage) async fn json<T: DeserializeOwned>(request: Request) -> Result<T, ApiError> {
    json_with_limit(request, MAX_JSON_BYTES).await
}

/// A route may allow a larger bounded wire representation without changing the
/// decoded field limits or widening every management mutation's body allowance.
pub(super) async fn json_with_limit<T: DeserializeOwned>(
    request: Request,
    limit: usize,
) -> Result<T, ApiError> {
    use std::error::Error as _;
    let bytes = timeout(JSON_TIMEOUT, to_bytes(request.into_body(), limit))
        .await
        .map_err(|_| ApiError::new(StatusCode::REQUEST_TIMEOUT, "body_timeout"))?
        .map_err(|error| {
            if error
                .source()
                .is_some_and(|source| source.is::<http_body_util::LengthLimitError>())
            {
                ApiError::new(StatusCode::PAYLOAD_TOO_LARGE, "body_too_large")
            } else {
                ApiError::new(StatusCode::BAD_REQUEST, "invalid_body")
            }
        })?;
    crate::manage::views::parse_object(&bytes)
        .map_err(|_| ApiError::new(StatusCode::BAD_REQUEST, "invalid_json"))
}
