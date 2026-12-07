use axum::Router;
use axum::http::{StatusCode, header};
use axum::response::{Html, IntoResponse, Redirect};
use axum::routing::get;

const ADMIN_HTML: &str = include_str!("../assets/admin.html");

/// Restrictive Content-Security-Policy for the zero-dependency embedded Admin Web UI.
pub const UI_CONTENT_SECURITY_POLICY: &str = "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'";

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
            (header::X_FRAME_OPTIONS, "DENY"),
            (header::REFERRER_POLICY, "no-referrer"),
            (header::CONTENT_SECURITY_POLICY, UI_CONTENT_SECURITY_POLICY),
        ],
        Html(ADMIN_HTML),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::{Body, to_bytes};
    use axum::http::Request;
    use tower::ServiceExt;

    #[tokio::test]
    async fn ui_serves_full_crud_tabs_and_is_xss_and_cdn_safe() {
        let app = router();

        let redirect = app
            .clone()
            .oneshot(Request::get("/").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(redirect.status(), StatusCode::TEMPORARY_REDIRECT);
        assert_eq!(redirect.headers().get(header::LOCATION).unwrap(), "/ui");

        let resp = app
            .oneshot(Request::get("/ui").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers().get(header::CACHE_CONTROL).unwrap(),
            "no-store"
        );
        assert_eq!(
            resp.headers().get(header::X_CONTENT_TYPE_OPTIONS).unwrap(),
            "nosniff"
        );
        assert_eq!(resp.headers().get(header::X_FRAME_OPTIONS).unwrap(), "DENY");
        assert_eq!(
            resp.headers().get(header::REFERRER_POLICY).unwrap(),
            "no-referrer"
        );
        assert_eq!(
            resp.headers().get(header::CONTENT_SECURITY_POLICY).unwrap(),
            UI_CONTENT_SECURITY_POLICY
        );

        let bytes = to_bytes(resp.into_body(), 2 * 1024 * 1024).await.unwrap();
        let html = String::from_utf8(bytes.to_vec()).unwrap();

        // Core shell & all 5 tabs / sections
        for needle in [
            "smsg Admin Console",
            "id=\"tab-overview\"",
            "id=\"tab-users\"",
            "id=\"tab-routes\"",
            "id=\"tab-logs\"",
            "id=\"tab-dlq\"",
            // Connectors CRUD + enriched stats
            "id=\"smpp-modal\"",
            "id=\"smpp-auto-ton-npi\"",
            "id=\"http-modal\"",
            "/admin/connectors/smpp",
            "/admin/connectors/http",
            "throttled_error_count",
            "effective_window",
            "last_activity_unix",
            // Groups & Users CRUD + live SMPP stats
            "id=\"group-quick-form\"",
            "id=\"user-gid-filter\"",
            "id=\"user-modal\"",
            "/admin/groups",
            "/admin/stats/users",
            // Filters & MT/MO Routes CRUD + Weighted preview + Route Tester
            "id=\"filter-modal\"",
            "QuotaThreshold",
            "id=\"route-modal\"",
            "RandomRoundrobin",
            "id=\"mt-routes-flush-btn\"",
            "id=\"mo-routes-flush-btn\"",
            "id=\"route-test-form\"",
            // Logs & Analytics + graceful disabled banner
            "/admin/logs",
            "/admin/analytics/summary",
            "CDR / Message Log store not enabled on this node",
            // Redacted SMPP password UI placeholder
            "cfg.password_set",
            "•••••••• (leave blank to keep)",
        ] {
            assert!(
                html.contains(needle),
                "expected /ui HTML to contain {needle}"
            );
        }

        // Zero external CDN dependencies, strict XSS-safe DOM, and never pre-fill cfg.password
        for forbidden in [
            "https://cdn.",
            "http://cdn.",
            "innerHTML",
            "outerHTML",
            "insertAdjacentHTML",
            "document.write",
            "cfg.password ||",
        ] {
            assert!(
                !html.contains(forbidden),
                "unexpected forbidden pattern in /ui HTML: {forbidden}"
            );
        }
    }
}
