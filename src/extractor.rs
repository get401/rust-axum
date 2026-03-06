use axum::{
    async_trait,
    extract::{FromRef, FromRequestParts},
    http::{header, request::Parts},
};
use get401::TokenClaims;

use crate::{auth::Get401Auth, rejection::AuthRejection};

/// Parse the `aact` cookie value from a `Cookie` header string.
pub(crate) fn extract_cookie(headers: &http::HeaderMap, name: &str) -> Option<String> {
    let raw = headers.get(header::COOKIE)?.to_str().ok()?;
    for part in raw.split(';') {
        let mut kv = part.splitn(2, '=');
        let key = kv.next()?.trim();
        if key == name {
            let val = kv.next().unwrap_or("").trim().to_string();
            if !val.is_empty() {
                return Some(val);
            }
        }
    }
    None
}

// ---------------------------------------------------------------------------
// Claims extractor
// ---------------------------------------------------------------------------

/// Axum extractor that requires a valid `aact` cookie.
///
/// Returns [`AuthRejection::MissingToken`] (401) when the cookie is absent and
/// [`AuthRejection::TokenExpired`] / [`AuthRejection::InvalidToken`] (401) on
/// verification failure.
///
/// The application state `S` must expose [`Get401Auth`] via [`FromRef`]
/// (or *be* a `Get401Auth` directly).
///
/// # Example
///
/// ```rust,no_run
/// use axum::{routing::get, Json, Router};
/// use get401_axum::{Claims, Get401Auth};
/// use serde_json::{json, Value};
///
/// async fn me(Claims(claims): Claims) -> Json<Value> {
///     Json(json!({ "user_id": claims.sub, "roles": claims.roles }))
/// }
///
/// let auth = Get401Auth::new("app-id", "https://myapp.com");
/// let app = Router::new().route("/me", get(me)).with_state(auth);
/// ```
pub struct Claims(pub TokenClaims);

#[async_trait]
impl<S> FromRequestParts<S> for Claims
where
    Get401Auth: FromRef<S>,
    S: Send + Sync,
{
    type Rejection = AuthRejection;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let auth = Get401Auth::from_ref(state);
        let token =
            extract_cookie(&parts.headers, "aact").ok_or(AuthRejection::MissingToken)?;

        let claims = auth
            .verifier
            .verify(&token)
            .await
            .map_err(AuthRejection::from)?;

        Ok(Claims(claims))
    }
}

// ---------------------------------------------------------------------------
// OptionalClaims extractor
// ---------------------------------------------------------------------------

/// Axum extractor that optionally reads the `aact` cookie.
///
/// Yields `None` when the token is absent or invalid — never rejects the
/// request. Useful for endpoints that serve different content based on
/// authentication status.
///
/// # Example
///
/// ```rust,no_run
/// use axum::{routing::get, Json, Router};
/// use get401_axum::{OptionalClaims, Get401Auth};
/// use serde_json::{json, Value};
///
/// async fn feed(OptionalClaims(claims): OptionalClaims) -> Json<Value> {
///     match claims {
///         Some(c) => Json(json!({ "feed": "personalised", "user": c.sub })),
///         None    => Json(json!({ "feed": "public" })),
///     }
/// }
/// ```
pub struct OptionalClaims(pub Option<TokenClaims>);

#[async_trait]
impl<S> FromRequestParts<S> for OptionalClaims
where
    Get401Auth: FromRef<S>,
    S: Send + Sync,
{
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let auth = Get401Auth::from_ref(state);
        let claims = match extract_cookie(&parts.headers, "aact") {
            Some(token) => auth.verifier.verify(&token).await.ok(),
            None => None,
        };
        Ok(OptionalClaims(claims))
    }
}
