//! Axum integration for [get401](https://get401.com) authentication.
//!
//! Provides two integration styles that can be mixed freely:
//!
//! ## Extractor style (recommended for per-handler auth)
//!
//! ```rust,no_run
//! use axum::{routing::get, Json, Router};
//! use get401_axum::{Claims, OptionalClaims, Get401Auth};
//! use serde_json::{json, Value};
//!
//! async fn me(Claims(claims): Claims) -> Json<Value> {
//!     Json(json!({ "user_id": claims.sub }))
//! }
//!
//! async fn feed(OptionalClaims(claims): OptionalClaims) -> Json<Value> {
//!     match claims {
//!         Some(c) => Json(json!({ "feed": "personalised", "user": c.sub })),
//!         None    => Json(json!({ "feed": "public" })),
//!     }
//! }
//!
//! let auth = Get401Auth::new("app-id", "https://myapp.com");
//! let app: Router = Router::new()
//!     .route("/me",   get(me))
//!     .route("/feed", get(feed))
//!     .with_state(auth);
//! ```
//!
//! ## Tower layer style (recommended for protecting route groups)
//!
//! ```rust,no_run
//! use axum::{routing::get, Router, Extension};
//! use get401::TokenClaims;
//! use get401_axum::{Get401Auth, RequireAuthLayer, RequireRolesLayer};
//!
//! async fn me(Extension(claims): Extension<TokenClaims>) -> String {
//!     claims.sub
//! }
//!
//! async fn admin() -> &'static str { "Admin" }
//!
//! let auth = Get401Auth::new("app-id", "https://myapp.com");
//!
//! let app: Router = Router::new()
//!     // single protected route
//!     .route("/me", get(me))
//!     .route_layer(RequireAuthLayer::new(auth.clone()))
//!     // role-protected group
//!     .route("/admin", get(admin))
//!     .route_layer(RequireRolesLayer::any(auth, ["ADMIN"]));
//! ```

pub mod auth;
pub mod extractor;
pub mod layer;
pub mod rejection;

pub use auth::Get401Auth;
pub use extractor::{Claims, OptionalClaims};
pub use layer::{
    AuthLayer, AuthMiddleware, RequireAuthLayer, RequireAuthMiddleware, RequireRolesLayer,
    RequireRolesMiddleware, RequireScopeLayer, RequireScopeMiddleware,
};
pub use rejection::AuthRejection;

// Re-export the core types so consumers need only one dependency in simple cases.
pub use get401::{Get401Error, PublicKeyData, TokenClaims};
