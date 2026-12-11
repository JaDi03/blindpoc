# Copyright (c), Mysten Labs, Inc.
# SPDX-License-Identifier: Apache-2.0
#!/bin/bash

# Gets the enclave id and CID
# expects there to be only one enclave running
ENCLAVE_ID=$(nitro-cli describe-enclaves | jq -r ".[0].EnclaveID")
ENCLAVE_CID=$(nitro-cli describe-enclaves | jq -r ".[0].EnclaveCID")

sleep 5
# Secrets-block
# The host keeps the enclave's key seed sealed with Seal; only the same enclave image can open it,
# so passing it back lets a restarted enclave recover its identity.
SEED_FILE=${SEED_FILE:-../packages/evaluator-host/enclave-seed.json}
if [ -f "$SEED_FILE" ]; then
  jq '{SEALED_SEED: .sealedSeed}' "$SEED_FILE" > secrets.json
else
  echo '{}' > secrets.json
fi
# This section will be populated by configure_enclave.sh based on secret configuration

cat secrets.json | socat - VSOCK-CONNECT:$ENCLAVE_CID:7777
socat TCP4-LISTEN:3000,bind=127.0.0.1,reuseaddr,fork VSOCK-CONNECT:$ENCLAVE_CID:3000 &

# Additional port configurations will be added here by configure_enclave.sh if needed
