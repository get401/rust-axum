use std::sync::Arc;

use get401::{Get401Client, TokenVerifier};

/// Shared get401 auth state.
///
/// Create once at startup and add to your Axum application state. All
/// extractors and middleware layers read the verifier from this struct.
///
/// # Minimal setup (state = `Get401Auth` directly)
///
/// ```rust,no_run
/// use axum::{Router, routing::get};
/// use get401_axum::Get401Auth;
///
/// async fn me_handler() {}
/// let auth = Get401Auth::new("app-id", "https://myapp.com");
/// let app: Router = Router::new()
///     .route("/me", get(me_handler))
///     .with_state(auth);
/// ```
///
/// # Composite state (app state contains `Get401Auth`)
///
/// ```rust,no_run
/// use axum::extract::FromRef;
/// use get401_axum::Get401Auth;
///
/// #[derive(Clone)]
/// struct AppState {
///     auth: Get401Auth,
///     // db: Pool, ...
/// }
///
/// impl FromRef<AppState> for Get401Auth {
///     fn from_ref(state: &AppState) -> Self { state.auth.clone() }
/// }
/// ```
#[derive(Clone)]
pub struct Get401Auth {
    pub(crate) verifier: Arc<TokenVerifier>,
}

impl Get401Auth {
    /// Create auth state using the default get401 host (`https://app.get401.com`).
    pub fn new(app_id: impl Into<String>, origin: impl Into<String>) -> Self {
        let client = Arc::new(Get401Client::new(app_id, origin));
        Self {
            verifier: Arc::new(TokenVerifier::new(client)),
        }
    }

    /// Create auth state with a custom host (useful for self-hosted or testing).
    pub fn with_host(
        app_id: impl Into<String>,
        origin: impl Into<String>,
        host: impl Into<String>,
    ) -> Self {
        let client = Arc::new(Get401Client::with_host(app_id, origin, host));
        Self {
            verifier: Arc::new(TokenVerifier::new(client)),
        }
    }
}
