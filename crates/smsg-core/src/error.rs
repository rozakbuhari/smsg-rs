use http::StatusCode;
use thiserror::Error;

/// Canonical SMPP v3.4/v5.0 status constants used across gateway error mapping.
pub mod smpp_status {
    pub const ESME_ROK: u32 = 0x0000_0000;
    pub const ESME_RINVMSGLEN: u32 = 0x0000_0001;
    pub const ESME_RINVCMDLEN: u32 = 0x0000_0002;
    pub const ESME_RINVCMDID: u32 = 0x0000_0003;
    pub const ESME_RINVBNDSTS: u32 = 0x0000_0004;
    pub const ESME_RALYBND: u32 = 0x0000_0005;
    pub const ESME_RINVPRTFLG: u32 = 0x0000_0006;
    pub const ESME_RSYSERR: u32 = 0x0000_0008;
    pub const ESME_RINVSRCADR: u32 = 0x0000_000A;
    pub const ESME_RINVDSTADR: u32 = 0x0000_000B;
    pub const ESME_RBINDFAIL: u32 = 0x0000_000D;
    pub const ESME_RINVPASWD: u32 = 0x0000_000E;
    pub const ESME_RINVSYSID: u32 = 0x0000_000F;
    pub const ESME_RMSGQFUL: u32 = 0x0000_0014;
    pub const ESME_RSUBMITFAIL: u32 = 0x0000_0045;
    pub const ESME_RTHROTTLED: u32 = 0x0000_0058;
    pub const ESME_RX_T_APPN: u32 = 0x0000_0064;
    pub const ESME_RUNKNOWNERR: u32 = 0x0000_00FF;
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum GatewayError {
    #[error("Authentication failure for username:{0}")]
    Authentication(String),

    #[error("Bind denied: {0}")]
    BindDenied(String),

    #[error("Authorization failed: {0}")]
    Authorization(String),

    #[error("Invalid destination address: {0}")]
    InvalidDestAddr(String),

    #[error("Invalid source address: {0}")]
    InvalidSourceAddr(String),

    #[error("Invalid priority: {0}")]
    InvalidPriority(String),

    #[error("Invalid content: {0}")]
    InvalidContent(String),

    #[error("Validation error: {0}")]
    Validation(String),

    #[error("Conflict: {0}")]
    Conflict(String),

    #[error("User throughput exceeded")]
    ThroughputExceeded,

    #[error("Message queue full: {0}")]
    QueueFull(String),

    #[error("No route found")]
    RouteNotFound,

    #[error("No bound connector available")]
    ConnectorNotFound,

    #[error("Cannot charge submit_sm: {0}")]
    Charging(String),

    #[error("Interceptor unavailable: {0}")]
    InterceptorUnavailable(String),

    #[error("Interception specific error code {http_status}")]
    InterceptorRejected { http_status: u16, smpp_status: u32 },

    #[error("Failed running interception script: {0}")]
    InterceptorFailed(String),

    #[error("Internal server error: {0}")]
    Internal(String),
}

impl GatewayError {
    pub fn http_status(&self) -> StatusCode {
        match self {
            Self::Authentication(_) | Self::ThroughputExceeded | Self::Charging(_) => {
                StatusCode::FORBIDDEN
            }
            Self::BindDenied(_) => StatusCode::FORBIDDEN,
            Self::Authorization(_)
            | Self::InvalidDestAddr(_)
            | Self::InvalidSourceAddr(_)
            | Self::InvalidPriority(_)
            | Self::InvalidContent(_)
            | Self::Validation(_)
            | Self::InterceptorFailed(_) => StatusCode::BAD_REQUEST,
            Self::Conflict(_) => StatusCode::CONFLICT,
            Self::RouteNotFound | Self::ConnectorNotFound => StatusCode::PRECONDITION_FAILED,
            Self::InterceptorUnavailable(_) | Self::QueueFull(_) => StatusCode::SERVICE_UNAVAILABLE,
            Self::InterceptorRejected { http_status, .. } => {
                StatusCode::from_u16(*http_status).unwrap_or(StatusCode::BAD_GATEWAY)
            }
            Self::Internal(_) => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }

    /// Formats Jasmin's legacy `/send` `text/plain` error body: `Error "<msg>"`.
    pub fn legacy_http_body(&self) -> String {
        format!("Error \"{}\"", self)
    }

    pub fn smpp_status(&self) -> u32 {
        match self {
            Self::Authentication(_) => smpp_status::ESME_RINVPASWD,
            Self::BindDenied(_) => smpp_status::ESME_RBINDFAIL,
            Self::Authorization(_) => smpp_status::ESME_RINVSYSID,
            Self::InvalidDestAddr(_) | Self::RouteNotFound => smpp_status::ESME_RINVDSTADR,
            Self::InvalidSourceAddr(_) => smpp_status::ESME_RINVSRCADR,
            Self::InvalidPriority(_) => smpp_status::ESME_RINVPRTFLG,
            Self::InvalidContent(_)
            | Self::Charging(_)
            | Self::InterceptorUnavailable(_)
            | Self::InterceptorFailed(_) => smpp_status::ESME_RSYSERR,
            Self::Validation(_) | Self::Conflict(_) => smpp_status::ESME_RX_T_APPN,
            Self::ThroughputExceeded => smpp_status::ESME_RTHROTTLED,
            Self::QueueFull(_) => smpp_status::ESME_RMSGQFUL,
            Self::ConnectorNotFound => smpp_status::ESME_RSUBMITFAIL,
            Self::InterceptorRejected { smpp_status, .. } => *smpp_status,
            Self::Internal(_) => smpp_status::ESME_RUNKNOWNERR,
        }
    }

    pub fn smpp_fatal_disconnect(&self) -> bool {
        matches!(self, Self::Validation(_))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn queue_full_maps_to_esme_rmsgqful_and_503() {
        let err = GatewayError::QueueFull("pending=1000000, max=1000000".into());
        assert_eq!(err.smpp_status(), smpp_status::ESME_RMSGQFUL);
        assert_eq!(err.http_status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(!err.smpp_fatal_disconnect());
    }
}
