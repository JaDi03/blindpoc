# BlindPoC

A bug bounty where the payout does not depend on the protocol owner.

A protocol locks a USDC bounty on Arc. A whitehat sends an exploit encrypted on Walrus
through Morse, readable only by an automatic evaluator. The evaluator runs the exploit
against the real contract. If it breaks the contract's rule, the whitehat is paid and the
protocol gets access to the exploit. If it does not, the USDC goes back and nobody sees the
code.

Work in progress for the Arc + Walrus Challenge.

## Layout

- `contracts/`: Solidity contracts (Foundry).
- `packages/core/`: evaluator, Morse and Arc clients (TypeScript).
- `packages/evaluator-host/`: the service next to the enclave that reads jobs and sends votes.
- `apps/web/`: the web for projects, researchers and public verification (Next.js).
- `enclave/`: the Nitro enclave that runs each PoC, and its Sui Move packages.

## Requirements

- Node 24 and pnpm 11 (`corepack enable`)
- Foundry (`forge`)

## Check

```bash
git clone --recurse-submodules https://github.com/JaDi03/blindpoc.git
cd blindpoc
pnpm install
pnpm lint
pnpm typecheck
pnpm build
```

## Deploy

The web runs in Docker behind Caddy, which gets an HTTPS certificate for your domain. On a Linux
server with Docker and ports 80 and 443 open, and your domain's A record pointing at it:

```bash
git clone --recurse-submodules https://github.com/JaDi03/blindpoc.git
cd blindpoc
cp .env.example .env
# fill section 2 (public network config), WEB_SUI_SPONSOR_SECRET_KEY,
# VERDICT_PUBLISHER_SUI_ADDRESS and BLINDPOC_WEB_DOMAIN
docker compose up -d --build
```

The web container gets only the variables listed in `docker-compose.yml`, never the evaluator's
keys, and keeps its state in a Docker volume. The chain values in section 2 are copied into the
page when it is built: after changing them, run `docker compose up -d --build` again.

The evaluator (the Nitro enclave and its host service on AWS EC2) is set up with
[docs/operations.md](docs/operations.md).

### What you trust in whoever serves the web

The page encrypts each PoC in the browser for the enclave whose image is fixed in the page, and
checks on Sui that the enclave was attested before it encrypts. That code comes from whoever
serves the web, so a server that changes the page can change those checks too. `/verify` runs its
checks on the server and links each record on Arc and Walrus so you can read them yourself. To
trust neither, run the web yourself from this repository.

## License

MIT
