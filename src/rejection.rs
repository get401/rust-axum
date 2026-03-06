use axum::{
    http::StatusCode,
    response::{IntoResponse, Response},
    Json,
};
use get401::Get401Error;
use serde_json::json;

/// The rejection type returned by [`Claims`](crate::Claims) and
/// [`RequireRolesLayer`](crate::RequireRolesLayer) when authentication or
/// authorisation fails.
///
/// Serialises to a JSON body `{"error": "<message>"}` with the appropriate
/// HTTP status code.
#[derive(Debug)]
pub enum AuthRejection {
    /// No `aact` cookie was present.
    MissingToken,
    /// The `exp` claim is in the past.
    TokenExpired,
    /// Token is malformed, has an invalid signature, or uses a disallowed algorithm.
    InvalidToken(String),
    /// The get401 backend could not be reached.
    ServiceUnavailable,
    /// The token does not carry the required roles or scope.
    Forbidden(String),
}

impl From<Get401Error> for AuthRejection {
    fn from(err: Get401Error) -> Self {
        match err {
            Get401Error::TokenExpired => AuthRejection::TokenExpired,
            Get401Error::InvalidToken(msg) => AuthRejection::InvalidToken(msg),
            Get401Error::InvalidAlgorithm(alg) => {
                AuthRejection::InvalidToken(format!(
                    "Token algorithm '{alg}' is not allowed; only EdDSA is accepted"
                ))
            }
            Get401Error::PublicKeyFetch(_) => AuthRejection::ServiceUnavailable,
            Get401Error::InsufficientPermissions => {
                AuthRejection::Forbidden("Insufficient permissions".to_string())
            }
        }
    }
}

impl IntoResponse for AuthRejection {
    fn into_response(self) -> Response {
        let (status, message): (StatusCode, String) = match self {
            AuthRejection::MissingToken => {
                (StatusCode::UNAUTHORIZED, "Authentication required.".into())
            }
            AuthRejection::TokenExpired => (
                StatusCode::UNAUTHORIZED,
                "Token has expired. Please log in again.".into(),
            ),
            AuthRejection::InvalidToken(msg) => (StatusCode::UNAUTHORIZED, msg),
            AuthRejection::ServiceUnavailable => (
                StatusCode::SERVICE_UNAVAILABLE,
                "Authentication service temporarily unavailable.".into(),
            ),
            AuthRejection::Forbidden(msg) => (StatusCode::FORBIDDEN, msg),
        };

        (status, Json(json!({ "error": message }))).into_response()
    }
}
