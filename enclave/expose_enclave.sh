# Copyright (c), Mysten Labs, Inc.
# SPDX-License-Identifier: Apache-2.0
#!/bin/bash

# Gets the enclave id and CID
# expects there to be only one enclave running
ENCLAVE_ID=$(nitro-cli describe-enclaves | jq -r ".[0].EnclaveID")
ENCLAVE_CID=$(nitro-cli describe-enclaves | jq -r ".[0].EnclaveCID")

sleep 5
# Secrets-block
# The host keeps the enclave's key seed sealed with Seal; only the same non-debug image can open it,
# so passing it back lets a restarted enclave recover its identity. A new identity needs a new
# registration and rotation, so the enclave starts without the seed only when FRESH_IDENTITY=1.
# (No line here may start with echo and name the secrets file: configure_enclave.sh deletes those.)
SEED_FILE=${SEED_FILE:-$(cd "$(dirname "$0")" && pwd)/../packages/evaluator-host/enclave-seed.json}
if [ "${FRESH_IDENTITY:-0}" = "1" ]; then
  printf '{}\n' > secrets.json
elif [ -f "$SEED_FILE" ]; then
  jq '{SEALED_SEED: .sealedSeed}' "$SEED_FILE" > secrets.json
else
  echo "No sealed seed at $SEED_FILE: set SEED_FILE, or FRESH_IDENTITY=1 for a new identity" >&2
  exit 1
fi
# This section will be populated by configure_enclave.sh based on secret configuration

cat secrets.json | socat - VSOCK-CONNECT:$ENCLAVE_CID:7777
socat TCP4-LISTEN:3000,bind=127.0.0.1,reuseaddr,fork VSOCK-CONNECT:$ENCLAVE_CID:3000 &

# Additional port configurations will be added here by configure_enclave.sh if needed
