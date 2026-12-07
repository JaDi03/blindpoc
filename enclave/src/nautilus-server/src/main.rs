// Copyright (c), Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

use anyhow::Result;
#[cfg(not(feature = "blindpoc-evaluator"))]
use axum::{routing::get, routing::post, Router};
#[cfg(not(feature = "blindpoc-evaluator"))]
use fastcrypto::{ed25519::Ed25519KeyPair, traits::KeyPair};
#[cfg(feature = "blindpoc-evaluator")]
use fastcrypto::{
    ed25519::{Ed25519KeyPair, Ed25519PrivateKey},
    traits::{KeyPair, ToFromBytes},
};
#[cfg(not(feature = "blindpoc-evaluator"))]
use nautilus_server::app::process_data;
#[cfg(not(feature = "blindpoc-evaluator"))]
use nautilus_server::common::{get_attestation, health_check};
use nautilus_server::AppState;
use std::sync::Arc;
#[cfg(not(feature = "blindpoc-evaluator"))]
use tower_http::cors::{Any, CorsLayer};
use tracing::info;

#[tokio::main]
async fn main() -> Result<()> {
    #[cfg(not(feature = "blindpoc-evaluator"))]
    let eph_kp = Ed25519KeyPair::generate(&mut rand::thread_rng());
    #[cfg(feature = "blindpoc-evaluator")]
    let (eph_kp, sui_kp_bytes) = {
        let mut seed = [0u8; 32];
        rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut seed);
        let priv_key = Ed25519PrivateKey::from_bytes(&seed)
            .map_err(|e| anyhow::anyhow!("Invalid Ed25519 seed: {e}"))?;
        (Ed25519KeyPair::from(priv_key), seed)
    };

    // This API_KEY value can be stored with secret-manager. To do that, follow the prompt `sh configure_enclave.sh`
    // Answer `y` to `Do you want to use a secret?` and finish. Otherwise, uncomment this code to use a hardcoded value.
    // let api_key = "045a27812dbe456392913223221306".to_string();
    #[cfg(not(any(
        feature = "seal-example",
        feature = "blindpoc-spike",
        feature = "blindpoc-evaluator"
    )))]
    let api_key = std::env::var("API_KEY").expect("API_KEY must be set");

    // NOTE: if built with `seal-example`, `blindpoc-spike`, or `blindpoc-evaluator`, `process_data` does not use this api_key from AppState.
    #[cfg(any(
        feature = "seal-example",
        feature = "blindpoc-spike",
        feature = "blindpoc-evaluator"
    ))]
    let api_key = String::new();

    #[cfg(any(feature = "blindpoc-spike", feature = "blindpoc-evaluator"))]
    let evm_kp = fastcrypto::secp256k1::Secp256k1KeyPair::generate(&mut rand::thread_rng());

    let state = Arc::new(AppState {
        eph_kp,
        #[cfg(any(feature = "blindpoc-spike", feature = "blindpoc-evaluator"))]
        evm_kp,
        #[cfg(feature = "blindpoc-evaluator")]
        sui_kp_bytes,
        #[cfg(feature = "blindpoc-evaluator")]
        eval_semaphore: Arc::new(tokio::sync::Semaphore::new(2)),
        api_key,
    });

    // Spawn host-only init server if seal-example feature is enabled
    #[cfg(feature = "seal-example")]
    {
        nautilus_server::app::spawn_host_init_server(state.clone()).await?;
    }

    #[cfg(feature = "blindpoc-evaluator")]
    let app = nautilus_server::build_evaluator_router(state);

    #[cfg(not(feature = "blindpoc-evaluator"))]
    let app = {
        // Define your own restricted CORS policy here if needed.
        let cors = CorsLayer::new().allow_methods(Any).allow_headers(Any);

        let app = Router::new()
            .route("/", get(ping))
            .route("/get_attestation", get(get_attestation))
            .route("/process_data", post(process_data))
            .route("/health_check", get(health_check));

        #[cfg(feature = "blindpoc-spike")]
        let app = app.route("/sign_evm", post(nautilus_server::app::sign_evm));

        app.with_state(state).layer(cors)
    };

    let listener = tokio::net::TcpListener::bind("0.0.0.0:3000").await?;
    info!("listening on {}", listener.local_addr().unwrap());
    axum::serve(listener, app.into_make_service())
        .await
        .map_err(|e| anyhow::anyhow!("Server error: {e}"))
}

#[cfg(not(feature = "blindpoc-evaluator"))]
async fn ping() -> &'static str {
    "Pong!"
}
