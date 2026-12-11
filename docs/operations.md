# Operations

How to run the BlindPoC evaluator (Nitro Enclave plus host service) on AWS, recover it after a
restart, and shut it down. Every command assumes a fresh clone of this repository.

## What runs where

| Piece | Where | Notes |
|---|---|---|
| `BlindEvaluator`, `BountyPool` | Arc Testnet | deployed with `contracts/script/Deploy.s.sol` |
| Enclave (`blindpoc-evaluator`) | Nitro Enclave on one EC2 instance | listens only on the instance's `127.0.0.1:3000` |
| Host service | same EC2 instance, systemd | `packages/evaluator-host`, no open ports |
| Web | same EC2 instance, systemd behind Caddy | `apps/web` on `127.0.0.1:3100`; Caddy opens 80 and 443 (section 7) |
| Enclave identity | Sui Testnet | `EnclaveConfig` (PCRs), `Enclave`, `AttestedEvmIdentity` |

The enclave's keys exist only in its memory. **Every enclave start produces a new identity**: it
must be registered on Sui and rotated in as the signer on Arc before it can vote.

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

Only port 22 is opened, and only to `OPERATOR_CIDR`. The script rewrites
`src/nautilus-server/run.sh` and `expose_enclave.sh` for the Arc RPC endpoint; those files are
measured into the PCRs, so commit them before building.

## 2. Build and start the enclave (on the instance)

Copy the repository at the commit you want to measure (for example with `git bundle`), then:

```bash
cd blindpoc/enclave
sg docker -c "make ENCLAVE_APP=blindpoc-evaluator"   # about 10 minutes; writes out/nitro.pcrs
cat out/nitro.pcrs
sudo nitro-cli run-enclave --cpu-count 2 --memory 512M --eif-path out/nitro.eif
sudo nitro-cli describe-enclaves                     # State RUNNING, Flags NONE
sudo setsid nohup bash expose_enclave.sh > ~/expose.log 2>&1 < /dev/null &
curl -s http://127.0.0.1:3000/health_check
```

`expose_enclave.sh` needs `sudo` because `nitro-cli describe-enclaves` must read its log file.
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
for votes and releases), `SUI_GAS_SPONSOR_SECRET_KEY` (pays Sui gas for the client's access;
never the enclave's key), `ENCLAVE_URL=http://127.0.0.1:3000`,
`SEAL_CLI_PATH=/home/ec2-user/.cargo/bin/seal-cli` and `ARC_START_BLOCK` (the deployment block).

```bash
sudo cp packages/evaluator-host/deploy/blindpoc-evaluator-host.service /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now blindpoc-evaluator-host
journalctl -u blindpoc-evaluator-host -f      # expect host_started, then vote_submitted, entry_released, handover_submitted
```

The host refuses to start if the local enclave's key differs from the `Enclave` object on Sui.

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

A restarted enclave has a new identity and the old one can no longer sign. Do sections 2 (start
and expose only, no rebuild) and 3 (no `update_pcrs`), then restart the host:
`sudo systemctl restart blindpoc-evaluator-host`.

Restart only when no paid job is waiting for its handover (every `pass` and `released` job in the
host state has a `handoverDigest`). A PocBox only accepts `add_client` from the enclave that was
registered when it was created, so a handover pending across a restart cannot be completed.

## 6. Shut everything down

```bash
sudo systemctl disable --now caddy blindpoc-web           # on the instance, if the web runs there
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

## 7. Run the web (on the instance)

The web runs next to the host, on `127.0.0.1:3100`, and Caddy serves it over HTTPS. You need a
domain whose DNS `A` record points to the instance's public IP (an Elastic IP keeps it fixed).

Build it once from the same commit as the host (Node and pnpm from section 4):

```bash
cd ~/blindpoc && pnpm install --frozen-lockfile
pnpm --filter @blindpoc/core build && pnpm --filter @blindpoc/web build
mkdir -p ~/.blindpoc-web
```

Create `/home/ec2-user/blindpoc-web.env` (mode `600`) from `.env.example`: the network block
(Arc and Sui URLs, contract addresses, Sui package and enclave ids, PCRs, `ARC_START_BLOCK`) and
the web block, with these values:

- `WEB_SUI_SPONSOR_SECRET_KEY`: the Sui key that pays gas, WAL and the relay tip for submissions
  and bounty rules. It needs SUI and WAL (`walrus get-wal --context testnet`).
- `VERDICT_PUBLISHER_SUI_ADDRESS`: the public address of the host's `SUI_GAS_SPONSOR_SECRET_KEY`,
  which owns the published verdict records that `/verify` reads.
- `SUBMIT_CLIENT_IP_HEADER=x-real-ip`: Caddy sets it to the client address.
- `SUBMIT_STATE_PATH=/home/ec2-user/.blindpoc-web/submit-state.json`,
  `POOL_SPEC_STATE_PATH=/home/ec2-user/.blindpoc-web/pool-spec-state.json`,
  `ARC_INDEX_STATE_PATH=/home/ec2-user/.blindpoc-web/arc-index.json`.
- `VERIFY_EXAMPLE_JOBS`: job numbers offered as examples on `/verify`, such as `10,9`; pick ones
  signed by the enclave registered today, one confirmed and one rejected.

```bash
sudo cp apps/web/deploy/blindpoc-web.service /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now blindpoc-web
curl -sI http://127.0.0.1:3100/ | head -1         # expect HTTP/1.1 200 OK
```

Install Caddy from its signed release (Amazon Linux is not in Caddy's package list), as a
service with the official unit file (https://caddyserver.com/docs/running#manual-installation):

```bash
cd /tmp && V=2.11.9 && U=https://github.com/caddyserver/caddy/releases/download/v$V
curl -fsSLO $U/caddy_${V}_linux_amd64.tar.gz && curl -fsSLO $U/caddy_${V}_checksums.txt
sha512sum -c --ignore-missing caddy_${V}_checksums.txt   # expect: OK
tar xzf caddy_${V}_linux_amd64.tar.gz caddy && sudo mv caddy /usr/bin/ && caddy version
sudo groupadd --system caddy
sudo useradd --system --gid caddy --create-home --home-dir /var/lib/caddy \
  --shell /usr/sbin/nologin --comment "Caddy web server" caddy
sudo curl -fsSL -o /etc/systemd/system/caddy.service \
  https://raw.githubusercontent.com/caddyserver/dist/master/init/caddy.service
sudo mkdir -p /etc/caddy && sudo cp ~/blindpoc/apps/web/deploy/Caddyfile /etc/caddy/Caddyfile
sudo mkdir -p /etc/systemd/system/caddy.service.d
printf '[Service]\nEnvironment=BLINDPOC_WEB_DOMAIN=%s\n' '<your-domain>' \
  | sudo tee /etc/systemd/system/caddy.service.d/domain.conf
sudo BLINDPOC_WEB_DOMAIN='<your-domain>' caddy validate --config /etc/caddy/Caddyfile
```

From your machine (AWS CLI, as in section 1), open ports 80 (certificate check and redirect) and
443 to everyone:

```bash
SG=$(aws ec2 describe-security-groups --region us-east-2 \
  --filters Name=group-name,Values=blindpoc-enclave-sg --query 'SecurityGroups[0].GroupId' --output text)
for P in 80 443; do
  aws ec2 authorize-security-group-ingress --region us-east-2 --group-id "$SG" \
    --protocol tcp --port $P --cidr 0.0.0.0/0
done
```

Back on the instance, start Caddy:

```bash
sudo systemctl daemon-reload && sudo systemctl enable --now caddy
journalctl -u caddy -f            # expect "certificate obtained successfully" for your domain
```

Then open `https://<your-domain>`. After pulling a new commit: rebuild as above and
`sudo systemctl restart blindpoc-web`. After editing the Caddyfile: `sudo systemctl reload caddy`.
The web keeps its index and daily limits in `~/.blindpoc-web`, so a restart reads only new blocks.
