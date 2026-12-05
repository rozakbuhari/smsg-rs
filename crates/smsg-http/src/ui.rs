use axum::Router;
use axum::http::{StatusCode, header};
use axum::response::{Html, IntoResponse, Redirect};
use axum::routing::get;

const ADMIN_HTML: &str = include_str!("../assets/admin.html");

/// Zero-dependency embedded Admin Web UI routes mounted outside Bearer authentication.
///
/// Serves only the static HTML/CSS/JS shell (zero secrets or live data). Every `/admin/*`
/// request made by the SPA carries the operator's `Authorization: Bearer <token>` header.
pub fn router() -> Router {
    Router::new()
        .route("/", get(redirect_to_ui))
        .route("/ui", get(serve_ui))
}

async fn redirect_to_ui() -> Redirect {
    Redirect::temporary("/ui")
}

async fn serve_ui() -> impl IntoResponse {
    (
        StatusCode::OK,
        [
            (header::CACHE_CONTROL, "no-store"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        ],
        Html(ADMIN_HTML),
    )
}
