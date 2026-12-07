use bytes::Bytes;
use http::{HeaderValue, Response, StatusCode};
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Empty};

use super::block::{BlockPage, BlockReason};
/// Body type of every response the proxy produces.
pub type ProxyBody = BoxBody<Bytes, hyper::Error>;
pub(super) fn status(code: StatusCode) -> Response<ProxyBody> {
    let mut res = Response::new(Empty::new().map_err(|never| match never {}).boxed());
    *res.status_mut() = code;
    res
}

/// Reference shown on a block page for a refused `CONNECT` (no session yet).
fn connect_reference() -> String {
    format!("ref {}", uuid::Uuid::now_v7())
}

pub(super) fn refuse(reason: BlockReason, site: String, code: StatusCode) -> Response<ProxyBody> {
    let reference = connect_reference();
    // The host is not logged: it is browsing data, not telemetry.
    tracing::info!(reason = ?std::mem::discriminant(&reason), %reference, %code, "CONNECT refused");
    BlockPage {
        reason,
        site,
        certificate: None,
        reference,
        request_reached_portal: false,
    }
    .response(code)
}

/// A refused `CONNECT` marked for the agent with one `x-sinete-auth-result`
/// value. Only the edge's own `CONNECT` answer carries it: inside a tunnel
/// the portal's headers pass through, so the agent cannot trust them there.
fn refuse_marked(reason: BlockReason, site: String, result: &'static str) -> Response<ProxyBody> {
    let mut response = refuse(reason, site, StatusCode::FORBIDDEN);
    response
        .headers_mut()
        .insert(crate::grpc::AUTH_RESULT, HeaderValue::from_static(result));
    response
}

pub(super) fn refuse_for_assurance(site: String) -> Response<ProxyBody> {
    refuse_marked(
        BlockReason::AssuranceRequired,
        site,
        crate::grpc::ASSURANCE_REQUIRED,
    )
}

/// The session is valid but its device is not released yet: the marker lets
/// the agent show "wait for an administrator" instead of "pair again".
pub(super) fn refuse_device_not_released(site: String) -> Response<ProxyBody> {
    refuse_marked(
        BlockReason::DeviceNotReleased,
        site,
        crate::grpc::DEVICE_NOT_RELEASED,
    )
}

/// The device session is no longer accepted (unknown, expired, revoked, or
/// its user disabled): the marker says only that, never which.
pub(super) fn refuse_invalid_session(site: String) -> Response<ProxyBody> {
    refuse_marked(
        BlockReason::SessionInvalid,
        site,
        crate::grpc::SESSION_INVALID,
    )
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_marked_connect_refusals_set_the_marker() {
        for (marked, value) in [
            (
                refuse_for_assurance("portal.example".into()),
                crate::grpc::ASSURANCE_REQUIRED,
            ),
            (
                refuse_invalid_session("portal.example".into()),
                crate::grpc::SESSION_INVALID,
            ),
            (
                refuse_device_not_released("portal.example".into()),
                crate::grpc::DEVICE_NOT_RELEASED,
            ),
        ] {
            assert_eq!(marked.status(), StatusCode::FORBIDDEN);
            let values: Vec<_> = marked
                .headers()
                .get_all(crate::grpc::AUTH_RESULT)
                .iter()
                .collect();
            assert_eq!(values, [value]);
        }
        for reason in [
            BlockReason::SessionInvalid,
            BlockReason::NoCertificate,
            BlockReason::AssuranceRequired,
            BlockReason::DeviceNotReleased,
        ] {
            let ordinary = refuse(reason, "portal.example".into(), StatusCode::FORBIDDEN);
            assert!(!ordinary.headers().contains_key(crate::grpc::AUTH_RESULT));
        }
    }
}
