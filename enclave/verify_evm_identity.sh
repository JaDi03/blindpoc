#!/bin/bash
set -euo pipefail

if [ "$#" -ne 7 ]; then
    echo "Usage: $0 <app_package_id> <module_name> <otw_name> <enclave_object_id> <signature_hex> <timestamp_ms> <evm_address>"
    exit 1
fi

APP_PACKAGE_ID="$1"
MODULE_NAME="$2"
OTW_NAME="$3"
ENCLAVE_OBJECT_ID="$4"
SIG_HEX="$5"
TIMESTAMP_MS="$6"
EVM_ADDRESS="$7"

SIG_ARRAY=$(SIG_HEX="$SIG_HEX" python3 - <<'EOF'
import os

hex_string = os.environ["SIG_HEX"].removeprefix("0x")
byte_values = [f"{int(hex_string[i:i+2], 16)}u8" for i in range(0, len(hex_string), 2)]
print(f"[{', '.join(byte_values)}]")
EOF
)

ACTIVE_ADDR=$(sui client active-address)

sui client ptb \
    --move-call "${APP_PACKAGE_ID}::blindpoc_spike::verify_evm_identity<${APP_PACKAGE_ID}::${MODULE_NAME}::${OTW_NAME}>" \
        "\"$EVM_ADDRESS\"" \
        "$TIMESTAMP_MS" \
        "vector$SIG_ARRAY" \
        "@$ENCLAVE_OBJECT_ID" \
    --assign attested_result \
    --transfer-objects "[attested_result]" "@${ACTIVE_ADDR}" \
    --gas-budget 100000000
