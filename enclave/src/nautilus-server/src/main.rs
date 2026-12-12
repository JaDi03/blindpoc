// Copyright (c), Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

use anyhow::Result;
#[cfg(not(feature = "blindpoc-evaluator"))]
use axum::{routing::get, routing::post, Router};
#[cfg(not(feature = "blindpoc-evaluator"))]
use fastcrypto::{ed25519::Ed25519KeyPair, traits::KeyPair};
#[cfg(not(feature = "blindpoc-evaluator"))]
use nautilus_server::app::process_data;
#[cfg(feature = "blindpoc-evaluator")]
use nautilus_server::app::seed::EnclaveKeys;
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
    let pcrs =
        nautilus_server::app::seed::ImagePcrs::read_own().map_err(|e| anyhow::anyhow!("{e}"))?;
    #[cfg(feature = "blindpoc-evaluator")]
    let keys = boot_keys(pcrs).await?;
    #[cfg(feature = "blindpoc-evaluator")]
    let sealed_seed = nautilus_server::app::seed::seal_seed(&keys, &pcrs)
        .map_err(|e| anyhow::anyhow!("Could not seal the key seed: {e}"))?;
    #[cfg(feature = "blindpoc-evaluator")]
    let EnclaveKeys {
        seed: sui_kp_bytes,
        eph_kp,
        evm_kp,
    } = keys;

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

    #[cfg(feature = "blindpoc-spike")]
    let evm_kp = fastcrypto::secp256k1::Secp256k1KeyPair::generate(&mut rand::thread_rng());

    let state = Arc::new(AppState {
        eph_kp,
        #[cfg(any(feature = "blindpoc-spike", feature = "blindpoc-evaluator"))]
        evm_kp,
        #[cfg(feature = "blindpoc-evaluator")]
        sui_kp_bytes,
        #[cfg(feature = "blindpoc-evaluator")]
        sealed_seed,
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

/// The keys of this run: a new seed on a first boot, or, when the host passes `SEALED_SEED`, the
/// seed recovered through Seal. Until then only attestation and recovery are served.
#[cfg(feature = "blindpoc-evaluator")]
async fn boot_keys(pcrs: nautilus_server::app::seed::ImagePcrs) -> Result<EnclaveKeys> {
    use nautilus_server::app::seed::{parse_sealed_seed, SeedRestore};

    let sealed = std::env::var("SEALED_SEED").unwrap_or_default();
    if sealed.trim().is_empty() {
        info!("no sealed seed: starting with a new identity");
        return EnclaveKeys::random().map_err(|e| anyhow::anyhow!("{e}"));
    }
    let sealed = parse_sealed_seed(sealed.trim(), &pcrs).map_err(|e| anyhow::anyhow!("{e}"))?;
    let boot = EnclaveKeys::random().map_err(|e| anyhow::anyhow!("{e}"))?;
    let boot_state = Arc::new(AppState {
        eph_kp: EnclaveKeys::from_seed(boot.seed)
            .map_err(|e| anyhow::anyhow!("{e}"))?
            .eph_kp,
        evm_kp: EnclaveKeys::random()
            .map_err(|e| anyhow::anyhow!("{e}"))?
            .evm_kp,
        sui_kp_bytes: boot.seed,
        sealed_seed: String::new(),
        eval_semaphore: Arc::new(tokio::sync::Semaphore::new(0)),
        api_key: String::new(),
    });
    let boot_pk =
        <fastcrypto::encoding::Hex as fastcrypto::encoding::Encoding>::encode(boot.ed25519_pk());
    let restore = Arc::new(SeedRestore::new(sealed, boot, pcrs));
    let recovered: Arc<std::sync::Mutex<Option<EnclaveKeys>>> =
        Arc::new(std::sync::Mutex::new(None));
    let done = Arc::new(tokio::sync::Notify::new());
    let app = nautilus_server::build_recovery_router(
        boot_state,
        restore,
        boot_pk,
        recovered.clone(),
        done.clone(),
    );

    info!("sealed seed found: waiting for the host to recover it through Seal");
    let listener = tokio::net::TcpListener::bind("0.0.0.0:3000").await?;
    let wait = done.clone();
    axum::serve(listener, app.into_make_service())
        .with_graceful_shutdown(async move { wait.notified().await })
        .await
        .map_err(|e| anyhow::anyhow!("Recovery server error: {e}"))?;
    let keys = recovered
        .lock()
        .map_err(|_| anyhow::anyhow!("Recovery state poisoned"))?
        .take()
        .ok_or_else(|| anyhow::anyhow!("Recovery server stopped without a seed"))?;
    info!("seed recovered: same identity as before the restart");
    Ok(keys)
}
