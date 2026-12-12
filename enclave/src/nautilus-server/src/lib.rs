// Copyright (c), Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::response::Response;
use axum::Json;
use fastcrypto::ed25519::Ed25519KeyPair;
use serde_json::json;
use std::fmt;

mod apps {
    #[cfg(feature = "twitter-example")]
    #[path = "twitter-example/mod.rs"]
    pub mod twitter_example;

    #[cfg(feature = "weather-example")]
    #[path = "weather-example/mod.rs"]
    pub mod weather_example;

    #[cfg(feature = "seal-example")]
    #[path = "seal-example/mod.rs"]
    pub mod seal_example;

    #[cfg(feature = "blindpoc-spike")]
    #[path = "blindpoc-spike/mod.rs"]
    pub mod blindpoc_spike;

    #[cfg(feature = "blindpoc-evaluator")]
    #[path = "blindpoc-evaluator/mod.rs"]
    pub mod blindpoc_evaluator;
}

pub mod app {
    #[cfg(feature = "twitter-example")]
    pub use crate::apps::twitter_example::*;

    #[cfg(feature = "weather-example")]
    pub use crate::apps::weather_example::*;

    #[cfg(feature = "seal-example")]
    pub use crate::apps::seal_example::*;

    #[cfg(feature = "blindpoc-spike")]
    pub use crate::apps::blindpoc_spike::*;

    #[cfg(feature = "blindpoc-evaluator")]
    pub use crate::apps::blindpoc_evaluator::*;
}

pub mod common;

/// App state, at minimum needs to maintain the ephemeral keypair.  
pub struct AppState {
    /// Ephemeral keypair on boot
    pub eph_kp: Ed25519KeyPair,
    /// Ephemeral secp256k1 keypair for EVM identity and signing
    #[cfg(any(feature = "blindpoc-spike", feature = "blindpoc-evaluator"))]
    pub evm_kp: fastcrypto::secp256k1::Secp256k1KeyPair,
    /// Raw 32-byte Ed25519 seed matching `eph_kp` for Seal certificate signing
    #[cfg(feature = "blindpoc-evaluator")]
    pub sui_kp_bytes: [u8; 32],
    /// Hex BCS of the key seed sealed with Seal, which the host keeps for the next boot
    #[cfg(feature = "blindpoc-evaluator")]
    pub sealed_seed: String,
    /// Concurrency limit for bounded EVM PoC evaluations
    #[cfg(feature = "blindpoc-evaluator")]
    pub eval_semaphore: std::sync::Arc<tokio::sync::Semaphore>,
    /// API key when querying api.weatherapi.com
    pub api_key: String,
}

/// Build the production HTTP router for the `blindpoc-evaluator` feature.
#[cfg(feature = "blindpoc-evaluator")]
pub fn build_evaluator_router(state: std::sync::Arc<AppState>) -> axum::Router {
    use axum::extract::DefaultBodyLimit;
    use axum::routing::{get, post};
    use tower_http::cors::{Any, CorsLayer};

    let cors = CorsLayer::new().allow_methods(Any).allow_headers(Any);
    axum::Router::new()
        .route("/", get(|| async { "Pong!" }))
        .route("/get_attestation", get(common::get_attestation))
        .route("/process_data", post(app::process_data))
        .route("/health_check", get(common::health_check))
        .route("/init_seal_fetch", post(app::init_seal_fetch))
        .route("/evaluate", post(app::evaluate))
        .route("/handover", post(app::handover))
        .route("/sealed_seed", get(sealed_seed))
        .route(
            "/seed_status",
            get(|| async { axum::Json(serde_json::json!({ "state": "ready" })) }),
        )
        .layer(DefaultBodyLimit::max(1024 * 1024))
        .with_state(state)
        .layer(cors)
}

/// The router a restarted enclave serves while the host recovers its sealed seed. Every evaluator
/// route answers 503 until then, so the host retries its work instead of dropping it.
#[cfg(feature = "blindpoc-evaluator")]
pub fn build_recovery_router(
    boot_state: std::sync::Arc<AppState>,
    restore: std::sync::Arc<app::seed::SeedRestore>,
    boot_pk: String,
    recovered: std::sync::Arc<std::sync::Mutex<Option<app::seed::EnclaveKeys>>>,
    done: std::sync::Arc<tokio::sync::Notify>,
) -> axum::Router {
    use app::seed::{RestoreCompleteRequest, RestoreInitRequest};
    use axum::routing::{get, post};

    let init = {
        let restore = restore.clone();
        move |Json(req): Json<RestoreInitRequest>| async move { restore.init(&req).map(Json) }
    };
    let complete = move |Json(req): Json<RestoreCompleteRequest>| async move {
        let keys = restore.complete(&req)?;
        let address = keys.sui_address().to_string();
        *recovered
            .lock()
            .map_err(|_| EnclaveError::GenericError("Recovery state poisoned".to_string()))? =
            Some(keys);
        done.notify_one();
        Ok::<_, EnclaveError>(Json(json!({ "state": "ready", "suiAddress": address })))
    };
    axum::Router::new()
        .route("/", get(|| async { "Pong!" }))
        .route("/get_attestation", get(common::get_attestation))
        .route(
            "/seed_status",
            get(move || async move {
                Json(json!({ "state": "restoring", "bootPublicKey": boot_pk }))
            }),
        )
        .route("/restore_seed/init", post(init))
        .route("/restore_seed/complete", post(complete))
        .fallback(|| async {
            EnclaveError::UpstreamError("The enclave is recovering its key seed".to_string())
        })
        .with_state(boot_state)
}

/// The sealed key seed and the Sui address it opens, for the host to keep; the seed stays secret.
#[cfg(feature = "blindpoc-evaluator")]
async fn sealed_seed(
    axum::extract::State(state): axum::extract::State<std::sync::Arc<AppState>>,
) -> axum::Json<serde_json::Value> {
    use fastcrypto::traits::KeyPair;
    let pk = state.eph_kp.public().as_ref().to_vec();
    axum::Json(serde_json::json!({
        "sealedSeed": state.sealed_seed,
        "publicKey": <fastcrypto::encoding::Hex as fastcrypto::encoding::Encoding>::encode(pk),
    }))
}

/// Implement IntoResponse for EnclaveError.
impl IntoResponse for EnclaveError {
    fn into_response(self) -> Response {
        let (status, error_message) = match self {
            EnclaveError::GenericError(e) => (StatusCode::BAD_REQUEST, e),
            EnclaveError::UpstreamError(e) => (StatusCode::SERVICE_UNAVAILABLE, e),
        };
        let body = Json(json!({
            "error": error_message,
        }));
        (status, body).into_response()
    }
}

/// Enclave errors enum.
#[derive(Debug)]
pub enum EnclaveError {
    GenericError(String),
    /// A dependency the enclave calls (such as the Arc RPC) failed; the caller may retry.
    UpstreamError(String),
}

impl fmt::Display for EnclaveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            EnclaveError::GenericError(e) | EnclaveError::UpstreamError(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for EnclaveError {}
