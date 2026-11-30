//! Traffic controls applied to every request, before any handler runs:
//!
//! 1. a request budget per client address (IPv6 per /64) and per session
//!    token, so one client cannot use up the server for everyone else;
//! 2. a cap on requests in progress: past it the server answers
//!    `503 busy` with `Retry-After` at once instead of queueing until
//!    memory runs out (load shedding);
//! 3. a time limit per request.
//!
//! These protect the machine as a whole, which matters on a server shared
//! with other sites: overload turns into fast, cheap refusals, never into
//! a process that eats all memory or CPU. The reverse proxy in front adds a
//! first, coarser layer (see `deploy/nginx/amanfold.conf`).

use std::{sync::Arc, time::Duration};

use axum::{
    body::Body,
    extract::{FromRequestParts, Request, State},
    http::header,
    middleware::Next,
    response::{IntoResponse, Response},
};
use sha2::{Digest, Sha256};
use tokio::sync::Semaphore;

use crate::{AppState, ClientIp, error::ApiError};

/// Admission control state.
pub struct Gate {
    in_flight: Arc<Semaphore>,
    timeout: Duration,
}

impl Gate {
    /// At most `max_in_flight` requests at once, each limited to `timeout`.
    pub fn new(max_in_flight: usize, timeout: Duration) -> Self {
        Self {
            in_flight: Arc::new(Semaphore::new(max_in_flight.max(1))),
            timeout,
        }
    }
}

/// Rate-limit key for a bearer token: a short hash, so raw tokens are
/// never kept as map keys.
fn token_key(req: &Request<Body>) -> Option<String> {
    let v = req.headers().get(header::AUTHORIZATION)?.as_bytes();
    let h = Sha256::new()
        .chain_update(b"amanfold/v1/rate-token")
        .chain_update(v)
        .finalize();
    Some(format!(
        "api-token:{}",
        data_encoding::HEXLOWER.encode(&h[..12])
    ))
}

/// The middleware (see the module docs).
pub async fn admit(State(st): State<Arc<AppState>>, req: Request<Body>, next: Next) -> Response {
    let (mut parts, body) = req.into_parts();
    let ip = match ClientIp::from_request_parts(&mut parts, &st).await {
        Ok(ip) => ip,
        Err(e) => return e.into_response(),
    };
    let req = Request::from_parts(parts, body);
    let limits = &st.cfg.limits;
    if let Err(e) = st.limiter.hit(&format!("api-ip:{}", ip.0), limits.api_ip) {
        return e.into_response();
    }
    if let Some(k) = token_key(&req) {
        if let Err(e) = st.limiter.hit(&k, limits.api_token) {
            return e.into_response();
        }
    }
    let Ok(_permit) = st.gate.in_flight.clone().try_acquire_owned() else {
        return ApiError::Busy.into_response();
    };
    match tokio::time::timeout(st.gate.timeout, next.run(req)).await {
        Ok(resp) => resp,
        Err(_) => ApiError::Timeout.into_response(),
    }
}
