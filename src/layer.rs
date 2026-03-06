use std::{
    future::Future,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};

use axum::{body::Body, response::Response};
use get401::{Get401Error, TokenClaims};
use http::{Request, StatusCode};
use serde_json::json;
use tower::{Layer, Service};

use crate::{auth::Get401Auth, extractor::extract_cookie};

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

fn json_error_response(status: StatusCode, message: &str) -> Response {
    let body = serde_json::to_vec(&json!({ "error": message })).unwrap_or_default();
    Response::builder()
        .status(status)
        .header("content-type", "application/json")
        .body(Body::from(body))
        .unwrap()
}

// ---------------------------------------------------------------------------
// AuthLayer — soft middleware
// ---------------------------------------------------------------------------
//
// Tries to verify the `aact` cookie and inserts `Option<TokenClaims>` as a
// request extension. Never rejects the request; downstream handlers decide
// what to do with an absent/invalid token.
//
// Usage:
//   app.layer(AuthLayer::new(auth.clone()))
//
// Then in a handler:
//   async fn handler(Extension(claims): Extension<Option<TokenClaims>>) { ... }

/// Tower [`Layer`] that populates `Option<TokenClaims>` as a request extension.
///
/// Never rejects — the extension is `None` for unauthenticated or invalid
/// requests. Combine with the [`Claims`](crate::Claims) extractor or with
/// [`RequireAuthLayer`] to enforce authentication.
///
/// ```rust,no_run
/// use axum::{Router, routing::get};
/// use get401_axum::{AuthLayer, Get401Auth};
///
/// async fn handler() {}
/// let auth = Get401Auth::new("app-id", "https://myapp.com");
/// let app: Router = Router::new()
///     .route("/me", get(handler))
///     .layer(AuthLayer::new(auth));
/// ```
#[derive(Clone)]
pub struct AuthLayer {
    auth: Get401Auth,
}

impl AuthLayer {
    pub fn new(auth: Get401Auth) -> Self {
        Self { auth }
    }
}

impl<S> Layer<S> for AuthLayer {
    type Service = AuthMiddleware<S>;

    fn layer(&self, inner: S) -> Self::Service {
        AuthMiddleware {
            inner,
            auth: self.auth.clone(),
        }
    }
}

/// The [`Service`] produced by [`AuthLayer`].
#[derive(Clone)]
pub struct AuthMiddleware<S> {
    inner: S,
    auth: Get401Auth,
}

impl<S> Service<Request<Body>> for AuthMiddleware<S>
where
    S: Service<Request<Body>, Response = Response> + Clone + Send + 'static,
    S::Future: Send + 'static,
{
    type Response = Response;
    type Error = S::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Response, S::Error>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, req: Request<Body>) -> Self::Future {
        let auth = self.auth.clone();
        let mut inner = self.inner.clone();

        Box::pin(async move {
            let token = extract_cookie(req.headers(), "aact");
            let claims: Option<TokenClaims> = match token {
                Some(t) => auth.verifier.verify(&t).await.ok(),
                None => None,
            };

            let (mut parts, body) = req.into_parts();
            parts.extensions.insert(claims);
            let req = Request::from_parts(parts, body);

            inner.call(req).await
        })
    }
}

// ---------------------------------------------------------------------------
// RequireAuthLayer — hard middleware
// ---------------------------------------------------------------------------
//
// Returns 401 when no valid token is present; inserts TokenClaims extension
// when successful. Use on protected route groups.
//
//   app.route("/me", get(handler))
//      .route_layer(RequireAuthLayer::new(auth.clone()))

/// Tower [`Layer`] that rejects unauthenticated requests with `401`.
///
/// On success, inserts the verified [`TokenClaims`] as a request extension so
/// downstream handlers can access them via
/// `Extension(claims): Extension<TokenClaims>`.
///
/// ```rust,no_run
/// use axum::{routing::get, Router, Extension};
/// use get401::TokenClaims;
/// use get401_axum::{RequireAuthLayer, Get401Auth};
///
/// async fn me(Extension(claims): Extension<TokenClaims>) -> String {
///     claims.sub
/// }
///
/// let auth = Get401Auth::new("app-id", "https://myapp.com");
/// let app: Router = Router::new()
///     .route("/me", get(me))
///     .route_layer(RequireAuthLayer::new(auth));
/// ```
#[derive(Clone)]
pub struct RequireAuthLayer {
    auth: Get401Auth,
}

impl RequireAuthLayer {
    pub fn new(auth: Get401Auth) -> Self {
        Self { auth }
    }
}

impl<S> Layer<S> for RequireAuthLayer {
    type Service = RequireAuthMiddleware<S>;

    fn layer(&self, inner: S) -> Self::Service {
        RequireAuthMiddleware {
            inner,
            auth: self.auth.clone(),
        }
    }
}

/// The [`Service`] produced by [`RequireAuthLayer`].
#[derive(Clone)]
pub struct RequireAuthMiddleware<S> {
    inner: S,
    auth: Get401Auth,
}

impl<S> Service<Request<Body>> for RequireAuthMiddleware<S>
where
    S: Service<Request<Body>, Response = Response> + Clone + Send + 'static,
    S::Future: Send + 'static,
{
    type Response = Response;
    type Error = S::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Response, S::Error>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, req: Request<Body>) -> Self::Future {
        let auth = self.auth.clone();
        let mut inner = self.inner.clone();

        Box::pin(async move {
            let token = match extract_cookie(req.headers(), "aact") {
                Some(t) => t,
                None => {
                    return Ok(json_error_response(
                        StatusCode::UNAUTHORIZED,
                        "Authentication required.",
                    ));
                }
            };

            let claims = match auth.verifier.verify(&token).await {
                Ok(c) => c,
                Err(Get401Error::TokenExpired) => {
                    return Ok(json_error_response(
                        StatusCode::UNAUTHORIZED,
                        "Token has expired. Please log in again.",
                    ));
                }
                Err(Get401Error::PublicKeyFetch(_)) => {
                    return Ok(json_error_response(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "Authentication service temporarily unavailable.",
                    ));
                }
                Err(e) => {
                    return Ok(json_error_response(
                        StatusCode::UNAUTHORIZED,
                        &e.to_string(),
                    ));
                }
            };

            let (mut parts, body) = req.into_parts();
            parts.extensions.insert(claims);
            inner.call(Request::from_parts(parts, body)).await
        })
    }
}

// ---------------------------------------------------------------------------
// RequireRolesLayer
// ---------------------------------------------------------------------------

/// Tower [`Layer`] that requires the token to carry specific roles.
///
/// Returns `401` when unauthenticated and `403` when the role check fails.
/// On success, inserts the verified [`TokenClaims`] as a request extension.
///
/// ```rust,no_run
/// use axum::{routing::delete, Router};
/// use get401_axum::{RequireRolesLayer, Get401Auth};
///
/// async fn delete_handler() {}
/// let auth = Get401Auth::new("app-id", "https://myapp.com");
///
/// let app: Router = Router::new()
///     .route("/admin/user/:id", delete(delete_handler))
///     // at least one of the given roles (use ::all() to require all)
///     .route_layer(RequireRolesLayer::any(auth, ["ADMIN"]));
/// ```
#[derive(Clone)]
pub struct RequireRolesLayer {
    auth: Get401Auth,
    roles: Arc<Vec<String>>,
    require_all: bool,
}

impl RequireRolesLayer {
    /// Require **at least one** of the given roles.
    pub fn any(auth: Get401Auth, roles: impl IntoIterator<Item = impl Into<String>>) -> Self {
        Self {
            auth,
            roles: Arc::new(roles.into_iter().map(Into::into).collect()),
            require_all: false,
        }
    }

    /// Require **every** role in the list.
    pub fn all(auth: Get401Auth, roles: impl IntoIterator<Item = impl Into<String>>) -> Self {
        Self {
            auth,
            roles: Arc::new(roles.into_iter().map(Into::into).collect()),
            require_all: true,
        }
    }
}

impl<S> Layer<S> for RequireRolesLayer {
    type Service = RequireRolesMiddleware<S>;

    fn layer(&self, inner: S) -> Self::Service {
        RequireRolesMiddleware {
            inner,
            auth: self.auth.clone(),
            roles: Arc::clone(&self.roles),
            require_all: self.require_all,
        }
    }
}

/// The [`Service`] produced by [`RequireRolesLayer`].
#[derive(Clone)]
pub struct RequireRolesMiddleware<S> {
    inner: S,
    auth: Get401Auth,
    roles: Arc<Vec<String>>,
    require_all: bool,
}

impl<S> Service<Request<Body>> for RequireRolesMiddleware<S>
where
    S: Service<Request<Body>, Response = Response> + Clone + Send + 'static,
    S::Future: Send + 'static,
{
    type Response = Response;
    type Error = S::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Response, S::Error>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, req: Request<Body>) -> Self::Future {
        let auth = self.auth.clone();
        let roles = Arc::clone(&self.roles);
        let require_all = self.require_all;
        let mut inner = self.inner.clone();

        Box::pin(async move {
            // --- authenticate ---
            let token = match extract_cookie(req.headers(), "aact") {
                Some(t) => t,
                None => {
                    return Ok(json_error_response(
                        StatusCode::UNAUTHORIZED,
                        "Authentication required.",
                    ));
                }
            };

            let claims = match auth.verifier.verify(&token).await {
                Ok(c) => c,
                Err(Get401Error::TokenExpired) => {
                    return Ok(json_error_response(
                        StatusCode::UNAUTHORIZED,
                        "Token has expired.",
                    ));
                }
                Err(Get401Error::PublicKeyFetch(_)) => {
                    return Ok(json_error_response(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "Authentication service temporarily unavailable.",
                    ));
                }
                Err(e) => {
                    return Ok(json_error_response(
                        StatusCode::UNAUTHORIZED,
                        &e.to_string(),
                    ));
                }
            };

            // --- authorise ---
            let role_refs: Vec<&str> = roles.iter().map(String::as_str).collect();
            let passes = if require_all {
                claims.has_all_roles(&role_refs)
            } else {
                claims.has_any_role(&role_refs)
            };

            if !passes {
                return Ok(json_error_response(
                    StatusCode::FORBIDDEN,
                    &format!("Required roles: {roles:?}"),
                ));
            }

            let (mut parts, body) = req.into_parts();
            parts.extensions.insert(claims);
            inner.call(Request::from_parts(parts, body)).await
        })
    }
}

// ---------------------------------------------------------------------------
// RequireScopeLayer
// ---------------------------------------------------------------------------

/// Tower [`Layer`] that requires the token to include a specific scope.
///
/// Returns `401` when unauthenticated and `403` when the scope is missing.
///
/// ```rust,no_run
/// use axum::{routing::post, Router};
/// use get401_axum::{RequireScopeLayer, Get401Auth};
///
/// async fn export_handler() {}
/// let auth = Get401Auth::new("app-id", "https://myapp.com");
/// let app: Router = Router::new()
///     .route("/reports/export", post(export_handler))
///     .route_layer(RequireScopeLayer::new(auth, "reports:export"));
/// ```
#[derive(Clone)]
pub struct RequireScopeLayer {
    auth: Get401Auth,
    scope: String,
}

impl RequireScopeLayer {
    pub fn new(auth: Get401Auth, scope: impl Into<String>) -> Self {
        Self {
            auth,
            scope: scope.into(),
        }
    }
}

impl<S> Layer<S> for RequireScopeLayer {
    type Service = RequireScopeMiddleware<S>;

    fn layer(&self, inner: S) -> Self::Service {
        RequireScopeMiddleware {
            inner,
            auth: self.auth.clone(),
            scope: self.scope.clone(),
        }
    }
}

/// The [`Service`] produced by [`RequireScopeLayer`].
#[derive(Clone)]
pub struct RequireScopeMiddleware<S> {
    inner: S,
    auth: Get401Auth,
    scope: String,
}

impl<S> Service<Request<Body>> for RequireScopeMiddleware<S>
where
    S: Service<Request<Body>, Response = Response> + Clone + Send + 'static,
    S::Future: Send + 'static,
{
    type Response = Response;
    type Error = S::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Response, S::Error>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, req: Request<Body>) -> Self::Future {
        let auth = self.auth.clone();
        let scope = self.scope.clone();
        let mut inner = self.inner.clone();

        Box::pin(async move {
            let token = match extract_cookie(req.headers(), "aact") {
                Some(t) => t,
                None => {
                    return Ok(json_error_response(
                        StatusCode::UNAUTHORIZED,
                        "Authentication required.",
                    ));
                }
            };

            let claims = match auth.verifier.verify(&token).await {
                Ok(c) => c,
                Err(Get401Error::TokenExpired) => {
                    return Ok(json_error_response(
                        StatusCode::UNAUTHORIZED,
                        "Token has expired.",
                    ));
                }
                Err(Get401Error::PublicKeyFetch(_)) => {
                    return Ok(json_error_response(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "Authentication service temporarily unavailable.",
                    ));
                }
                Err(e) => {
                    return Ok(json_error_response(
                        StatusCode::UNAUTHORIZED,
                        &e.to_string(),
                    ));
                }
            };

            if !claims.has_scope(&scope) {
                return Ok(json_error_response(
                    StatusCode::FORBIDDEN,
                    &format!("Required scope: '{scope}'"),
                ));
            }

            let (mut parts, body) = req.into_parts();
            parts.extensions.insert(claims);
            inner.call(Request::from_parts(parts, body)).await
        })
    }
}
