# Operations

How to run the BlindPoC evaluator (Nitro Enclave plus host service) on AWS, recover it after a
restart, and shut it down. Every command assumes a fresh clone of this repository.

## What runs where

| Piece | Where | Notes |
|---|---|---|
| `BlindEvaluator`, `BountyPool` | Arc Testnet | deployed with `contracts/script/Deploy.s.sol` |
| Enclave (`blindpoc-evaluator`) | Nitro Enclave on one EC2 instance | listens only on the instance's `127.0.0.1:3000` |
| Host service | same EC2 instance, systemd | `packages/evaluator-host`, no open ports |
| Enclave identity | Sui Testnet | `EnclaveConfig` (PCRs), `Enclave`, `AttestedEvmIdentity` |
| Web | any server with Docker, or the same instance | `docker compose up -d --build` (README, Deploy) |

The enclave's keys exist only in its memory. Its key seed leaves it only sealed with Seal, to an
identity that names the image's PCRs and the seed's key: only a non-debug enclave of the same
image can open it, so a restart keeps the identity (section 5). A new image has a
new identity: it is registered on Sui and rotated in as the signer on Arc (section 3) before it
can vote.

## 0. Publish the Sui packages (once per deployment)

The packages are published immutable: nobody, the publisher included, can upgrade them later, so
no new version can widen who may open a sealed PoC or a sealed seed. A fix means publishing new
packages and updating the ids below. From `enclave/move`, with the Sui CLI on testnet, `jq`, and
an account with enough SUI (each publish can cost over 1 SUI of gas on testnet; `sui client
publish --dry-run` shows the cost), publish in this order and make each `UpgradeCap` immutable at
once:

```bash
set -e
for pkg in enclave blindpoc-spike blindpoc-poc; do
  (cd $pkg && sui client publish --gas-budget 2000000000 --json > ../publish-$pkg.json)
  CAP=$(jq -r '.objectChanges[] | select(.objectType=="0x2::package::UpgradeCap") | .objectId' publish-$pkg.json)
  sui client call --package 0x2 --module package --function make_immutable --args $CAP --gas-budget 10000000
done
```

Each `publish-<pkg>.json` lists the new package id (`"type": "published"`) and, for
`blindpoc-spike`, the `EnclaveConfig` and its `Cap` (kept by the publishing account, which runs
`update_pcrs` in section 3). Put the ids in `.env` (`SUI_ENCLAVE_PACKAGE_ID`,
`SUI_APP_PACKAGE_ID`, `SUI_ENCLAVE_CONFIG_ID`, `SUI_POC_BOX_PACKAGE_ID`) and the `blindpoc_poc`
id in `enclave/src/nautilus-server/src/apps/blindpoc-evaluator/seal_config.yaml`, which is built
into the enclave image. Check on Sui that each `UpgradeCap` is gone (`sui client object <cap>`
reports it deleted).

## 1. Launch the instance

Requirements on your machine: AWS CLI v2, `yq`, an AWS profile with EC2 rights.

```bash
cd enclave
export AWS_PROFILE=<profile> REGION=us-east-2 INSTANCE_TYPE=m6a.xlarge VOLUME_SIZE=50
export AMI_ID=$(aws ssm get-parameter --region "$REGION" \
  --name /aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64 \
  --query Parameter.Value --output text)
export KEY_PAIR=<ec2-key-pair-name> OPERATOR_CIDR=<your-public-ip>/32 EC2_INSTANCE_NAME=blindpoc-evaluator
echo n | bash configure_enclave.sh blindpoc-evaluator
```

Only port 22 is opened, and only to `OPERATOR_CIDR`. To serve the web from this instance too,
open 80 and 443 in its security group; the enclave stays on `127.0.0.1` and the host opens no
port, but the instance is then reachable from the internet. The script rewrites
`src/nautilus-server/run.sh` and `expose_enclave.sh` for the Arc RPC endpoint; those files are
measured into the PCRs, so commit them before building.

## 2. Build and start the enclave (on the instance)

Clone the repository at the commit you want to measure, then build:

```bash
git clone https://github.com/JaDi03/blindpoc.git blindpoc && git -C blindpoc checkout <commit>
cd blindpoc/enclave
sg docker -c "make ENCLAVE_APP=blindpoc-evaluator"   # about 10 minutes; writes out/nitro.pcrs
cat out/nitro.pcrs
# the enclave reaches Arc only through this proxy; start it before the enclave
pgrep -f "[v]sock-proxy 8101" || sudo setsid nohup vsock-proxy 8101 rpc.testnet.arc.io 443 \
  --config /etc/nitro_enclaves/vsock-proxy.yaml > ~/vsock-arc.log 2>&1 < /dev/null &
sudo nitro-cli run-enclave --cpu-count 2 --memory 512M --eif-path out/nitro.eif
sudo nitro-cli describe-enclaves                     # State RUNNING, Flags NONE
# first start of this image: no sealed seed yet, so allow a new identity (section 3 registers it)
sudo FRESH_IDENTITY=1 setsid nohup bash expose_enclave.sh > ~/expose.log 2>&1 < /dev/null &
curl -s http://127.0.0.1:3000/health_check
# the health check opens a connection to the Arc proxy; expect an ESTAB line on 3:8101
(curl -s -o /dev/null http://127.0.0.1:3000/health_check &)
for i in $(seq 1 20); do sudo ss --vsock -a -n | grep -v LISTEN | grep ":8101"; sleep 0.05; done | sort -u
```

The launch script starts the Arc proxy only on the instance's first boot. An enclave started
without it cannot reach Arc, and it keeps failing even after the proxy comes up: its calls end in
`{"error":"Arc RPC request failed"}`. Start the proxy, then restart the enclave (section 5).

`expose_enclave.sh` needs `sudo` because `nitro-cli describe-enclaves` must read its log file.
Without `FRESH_IDENTITY=1` it passes the enclave the sealed seed in
`../packages/evaluator-host/enclave-seed.json` (or `SEED_FILE`), and stops with
`No sealed seed at ...` in `~/expose.log` if there is none, so a restart never starts a new
identity by mistake.
In `/health_check`, `"rpc.testnet.arc.io": false` only means the RPC answers `404` to a plain
`GET`; it is not a connectivity failure.

If the enclave stops right after starting, rerun it with `--debug-mode --attach-console` to read
the console (debug mode zeroes the PCRs, so never register a debug enclave).

## 3. Register the enclave on Sui and rotate it in on Arc

With the Sui CLI on the account that owns the `Cap` of the `EnclaveConfig`, and an SSH tunnel to
the instance (`ssh -L 13000:127.0.0.1:3000 ec2-user@<instance>`):

```bash
cd enclave
sui client call --function update_pcrs --module enclave --package $ENCLAVE_PACKAGE_ID \
  --type-args "$APP_PACKAGE_ID::blindpoc_spike::BLINDPOC_SPIKE" \
  --args $ENCLAVE_CONFIG_OBJECT_ID $CAP_OBJECT_ID 0x$PCR0 0x$PCR1 0x$PCR2 --gas-budget 50000000
bash register_enclave.sh $ENCLAVE_PACKAGE_ID $APP_PACKAGE_ID $ENCLAVE_CONFIG_OBJECT_ID \
  http://127.0.0.1:13000 blindpoc_spike BLINDPOC_SPIKE          # prints the new Enclave object id
curl -s -X POST -H 'content-type: application/json' -d '{"payload":{}}' \
  http://127.0.0.1:13000/process_data                           # signature, timestamp_ms, evm_address
bash verify_evm_identity.sh $APP_PACKAGE_ID blindpoc_spike BLINDPOC_SPIKE <enclave_id> \
  <signature> <timestamp_ms> <evm_address>                      # prints the Sui digest
```

`update_pcrs` is needed only when the PCRs changed. Then, from the admin wallet on Arc (the
`attestationDigest` is the base58 Sui digest of `verify_evm_identity`, decoded to 32 bytes hex):

```bash
cast send $BLIND_EVALUATOR_ADDRESS "proposeRotation(address,address,address,bytes32)" \
  <current_signer> <enclave_evm_address> <payout_address> <attestation_digest_hex> \
  --rpc-url $ARC_RPC_URL --account <keystore>
# wait rotationDelay (600 s); anyone may apply it
cast send $BLIND_EVALUATOR_ADDRESS "applyRotation()" --rpc-url $ARC_RPC_URL --account <keystore>
```

Update `SUI_ENCLAVE_ID` and, if they changed, `ENCLAVE_PCR0..2` in the host's env file.

## 4. Run the host service (on the instance)

```bash
sudo dnf install -y nodejs24 nodejs24-npm && sudo npm-24 install -g pnpm@11.2.2
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y && source ~/.cargo/env
cargo install --locked -j 2 --git https://github.com/MystenLabs/seal \
  --rev 489e79e2da89e1adbb5899dce9fda495b8faea60 seal-cli
cd ~/blindpoc && pnpm install --frozen-lockfile
pnpm --filter @blindpoc/core build && pnpm --filter @blindpoc/evaluator-host build
```

Create `/home/ec2-user/blindpoc-host.env` (mode `600`) from the variables in `.env.example`:
the deployed addresses, the Sui enclave ids and PCRs, `ARC_RELAYER_PRIVATE_KEY` (pays Arc gas
for votes and releases), `SUI_GAS_SPONSOR_SECRET_KEY` (pays Sui gas for the client's access and
for attesting the enclave's key; never the enclave's key), `ENCLAVE_URL=http://127.0.0.1:3000`,
`SEAL_CLI_PATH=/home/ec2-user/.cargo/bin/seal-cli` and `ARC_START_BLOCK` (the deployment block).

```bash
sudo cp packages/evaluator-host/deploy/blindpoc-evaluator-host.service /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now blindpoc-evaluator-host
journalctl -u blindpoc-evaluator-host -f      # expect host_started, then vote_submitted, entry_released, handover_submitted
```

The host refuses to start if the local enclave's key differs from the `Enclave` object on Sui.
On its first start with a new enclave it attests the enclave's key on Sui, stores the sealed seed
in `HOST_SEED_PATH` and logs `enclave_seed_stored`; keep that file with the host state.

Build the host and the EIF from the same commit: after pulling a new commit, rebuild the EIF
(section 2) before restarting the host, because the two speak the same request format.

A job that gets no vote before it expires pays the whitehat nothing, so keep the host down for
less time than the shortest open job has left.

The host only evaluates a PoC whose Walrus blob is certified, not deletable and stored for at
least `POC_BLOB_MIN_EPOCHS_LEFT` more epochs (default 2; a testnet epoch is one day). Otherwise
it logs `poc_blob_not_durable` with the reason and checks again on the next poll.

Once Arc settles a verdict, the host stores it on Walrus as a public, signed record and logs
`verdict_published` with its blob id. The sponsor key pays for it, so that account also needs WAL:
convert some of its SUI with `walrus get-wal --context testnet` (Walrus CLI). `VERDICT_BLOB_EPOCHS`
sets how long each record is stored and `HOST_MAX_DAILY_VERDICTS` caps how many are published per
UTC day. Without WAL the log repeats `verdict_publish_failed`; votes and handovers are not affected.

Gas is paid from `Coin<SUI>` objects. When the sponsor's SUI sits in its address balance, the
host turns 0.2 SUI of it into a coin before the handover. If the whole balance is too low, the
log repeats `handover_retry_later` until the sponsor is funded.

## 5. After an enclave restart

The enclave keeps its identity across restarts. The host stores the enclave's key seed, sealed
with Seal, in `HOST_SEED_PATH`; only a non-debug enclave of the same image can open it. Start and
expose the enclave (section 2 without `FRESH_IDENTITY=1`, no rebuild: `expose_enclave.sh` passes
the sealed seed back), then
restart the host: `sudo systemctl restart blindpoc-evaluator-host`. The host attests the new boot
key on Sui, relays the key servers' encrypted answers and logs `enclave_seed_recovered`. The Sui
and Arc identities stay the same, so section 3 is not needed, and PoCs and handovers that were
pending continue.

A new image (new PCRs) cannot open the old seed, and the enclave refuses to start with it. Start
a new image with the section 2 command as written (`FRESH_IDENTITY=1`), then do section 3 for its
new identity. The host then logs `enclave_new_identity` and keeps the earlier record in the seed
file.

If an enclave of the same image was started with `FRESH_IDENTITY=1` by mistake, the host made the
new key the main record. To go back to the registered identity, from `packages/evaluator-host`:
`jq '.previous[-1] + {previous: .previous[:-1]}' enclave-seed.json > seed.tmp && mv seed.tmp enclave-seed.json`,
then restart the enclave without `FRESH_IDENTITY=1` and restart the host.

### After stopping and starting the instance

A stopped instance keeps its disk, so the image, the host state and the env file survive. Its
public IP changes, and the Arc proxy is gone. Run the proxy command of section 2 before the
enclave, then do this section. To pause between sessions:
`aws ec2 stop-instances --region us-east-2 --instance-ids <instance-id>`.

## 6. Shut everything down

Terminating the instance deletes its disk and the sealed seed with it. To run the same image again
later with the same identity, first copy `packages/evaluator-host/enclave-seed.json` and the host
state file off the instance (`scp`); otherwise the next start is a new identity (section 3). On
the new instance, put both files back in `packages/evaluator-host/` before starting anything,
build the EIF from the same commit (same PCRs), and start the enclave with the section 2 command
without `FRESH_IDENTITY=1`, then the host as in section 5.

```bash
sudo systemctl disable --now blindpoc-evaluator-host      # on the instance
sudo nitro-cli terminate-enclave --all
aws ec2 terminate-instances --region us-east-2 --instance-ids <instance-id>
aws ec2 wait instance-terminated --region us-east-2 --instance-ids <instance-id>
aws ec2 describe-instances --region us-east-2 \
  --filters Name=instance-state-name,Values=pending,running,stopping,stopped \
  --query 'Reservations[].Instances[].InstanceId'          # expect []
aws ec2 describe-volumes --region us-east-2 --query 'Volumes[].VolumeId'   # expect []
aws ec2 delete-key-pair --region us-east-2 --key-name <ec2-key-pair-name>
```

The security group `blindpoc-enclave-sg` costs nothing and can be reused by the next launch.
