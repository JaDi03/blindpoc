<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="apps/web/public/brand/logo-dark.svg">
    <img src="apps/web/public/brand/logo-light.svg" alt="BlindPoC" width="280">
  </picture>
</p>

[![CI](https://github.com/JaDi03/blindpoc/actions/workflows/ci.yml/badge.svg)](https://github.com/JaDi03/blindpoc/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](#license)
[![Live on Arc Testnet](https://img.shields.io/badge/live-blindpoc.wipdev.xyz-F25C05)](https://blindpoc.wipdev.xyz)

[![Arc](https://img.shields.io/badge/Arc-USDC%20payouts-1f6feb)](https://www.arc.io/)
[![ERC-8183](https://img.shields.io/badge/ERC--8183-job%20escrow-555)](https://eips.ethereum.org/EIPS/eip-8183)
[![Walrus](https://img.shields.io/badge/Walrus-storage-2ea44f)](https://walrus.xyz/)
[![Morse](https://img.shields.io/badge/Morse-Walrus%20%2B%20Seal%20kit-6f42c1)](https://docs.morsecms.xyz/)
[![Seal](https://img.shields.io/badge/Seal-encryption-0e8a16)](https://github.com/MystenLabs/seal)
[![Sui](https://img.shields.io/badge/Sui-attestation-4da2ff)](https://www.sui.io/)
[![Nautilus](https://img.shields.io/badge/Nautilus-AWS%20Nitro%20enclave-ff9900)](https://docs.sui.io/sui-stack/nautilus)

Bug bounties where nobody reads the exploit before it is paid, and the project cannot refuse to
pay an exploit that breaks its contract.

- Live site (Arc Testnet): https://blindpoc.wipdev.xyz
- Demo video (2 min): https://x.com/_Ja_V1/status/2131952968878502235
- Check a real verdict, no wallet needed: [job 10, paid](https://blindpoc.wipdev.xyz/verify?job=10)
  and [job 9, rejected](https://blindpoc.wipdev.xyz/verify?job=9)
- Built for the Arc + Walrus Challenge.

## The problem

In a bug bounty, someone has to trust first. If the researcher sends the exploit, the project
can read it, fix the bug quietly and call it invalid. If the project pays first, it pays for a
finding it has not seen. Today a platform or a committee sits in the middle, and both sides
trust it.

BlindPoC removes that middle. The project locks the payout in USDC on Arc before any exploit
arrives. The researcher's exploit is encrypted in their browser and stored on Walrus, and only a
sealed machine can open it: an AWS Nitro enclave whose code fingerprint is registered on Sui. If
the exploit breaks the contract, Arc pays the researcher on its own, and only then does the
project get the key to read it.

## How it works

![How BlindPoC works](docs/how-it-work.svg)

1. **The project locks the payout.** It uploads its compiled contracts (`forge build` output) and
   its `.sol` files, says what counts as broken, and locks the USDC in `BountyPool` on Arc. The
   site checks every source file against the bytecode, and the rules and sources are stored on
   Walrus.
2. **The researcher builds and tries a PoC.** They build it from the contract's functions and run
   it in their browser with the same rule the evaluator uses. Nothing leaves their machine while
   they try.
3. **They send it, encrypted.** The browser encrypts the PoC with Seal and it is stored on
   Walrus. A `PocBox` object on Sui holds its access rule. The researcher opens a job on Arc and
   posts a bond.
4. **The enclave runs it in private.** The host service sees the job on Arc and hands it to the
   enclave, the only party Seal lets decrypt the PoC at this point. The enclave runs it in an
   EVM against the bounty rules and signs the verdict.
5. **Arc pays.** `BlindEvaluator` accepts only a verdict signed by the attested enclave. On a
   pass, the researcher is paid in USDC and gets the bond back. A failing PoC loses the bond.
6. **The project reads the paid PoC.** After payment the enclave adds the project to the PoC's
   access rule on Sui, and the project decrypts it in its own browser.
7. **Anyone checks the verdict.** The enclave signs a public record of the verdict, without the
   PoC, and the host stores it on Walrus through Morse. `/verify?job=N` checks that the attested
   enclave signed it and that it matches what Arc stored. Changing one byte makes the check fail.

## Screens

From the live testnet run of bounty #5 and job 10.

| The project | The researcher |
|---|---|
| ![The project sets the payout, bond and fees, then creates the bounty](docs/screens/owner-create-bounty.png) | ![The researcher tries the PoC in the browser, sees it breaks the contract, and submits it](docs/screens/researcher-broken-and-submit.png) |
| Sets the payout, the bond and the fees, then locks 2.2 USDC on Arc. | Tries the PoC in the browser, sees it breaks the contract, and sends it encrypted. |
| ![Bounty #5 with its terms and the source code checked against the bytecode](docs/screens/owner-bounty-page.png) | ![My submissions: job 10 confirmed and the bond sent back](docs/screens/researcher-paid.png) |
| The bounty page shows the terms and every source file checked against the bytecode. | Job 10 is confirmed: paid in USDC, with the bond sent back to the wallet. |

## Sponsor technology and what each one does here

| Technology | What BlindPoC uses it for | Where in the code |
| --- | --- | --- |
| [Arc](https://www.arc.io/) | Holds each payout, bond and fee in USDC, and pays the researcher on the enclave's signed verdict with no human approval | [`contracts/src`](contracts/src) |
| [Walrus](https://walrus.xyz/) | Stores the encrypted PoCs, the bounty rules and verified sources, and the public verdict records | [`apps/web/src/server/submit/chain.ts`](apps/web/src/server/submit/chain.ts), [`apps/web/src/server/pools`](apps/web/src/server/pools) |
| [Morse](https://docs.morsecms.xyz/) | Writes and reads the public verdict records on Walrus, and gives the list of Seal key servers | [`packages/evaluator-host/src/cli.ts`](packages/evaluator-host/src/cli.ts) |
| [Seal](https://github.com/MystenLabs/seal) | Encrypts each PoC so that only the enclave can open it, and the project only after payment | [`enclave/move/blindpoc-poc/sources/poc_box.move`](enclave/move/blindpoc-poc/sources/poc_box.move) |
| [Sui](https://www.sui.io/) | Registers the enclave's code fingerprint (PCRs) and key, and holds each PoC's access rule | [`enclave/move`](enclave/move) |
| [Nautilus](https://docs.sui.io/sui-stack/nautilus) | Runs the PoC inside an AWS Nitro enclave that nobody can look into, us included | [`enclave/src/nautilus-server`](enclave/src/nautilus-server) |

## On-chain proof

Every link opens a public explorer. The jobs below ran on 2026-12-10 and 2026-12-11 with real
wallets through the live site. They used the previous version of the `blindpoc_poc` Sui package;
the Arc contracts are the same ones deployed today.

### A paid PoC (job 10) and a rejected one (job 9)

| Step | Chain | Job 10 (breaks the contract) | Job 9 (does not) |
| --- | --- | --- | --- |
| Bounty created, payout locked in USDC | Arc | [pool 5](https://explorer.testnet.arc.io/tx/0x9b974d551da0aaaa6bfcb635e2d1f79e65dee212b00769587da3b4fa94565740) | same pool |
| Bounty rules and sources | Walrus | [blob](https://walruscan.com/testnet/blob/hQ9SnqTthJHWsD2Gdmcw_3CUsRm8BPK0WSD10EoiBxI) | same |
| Encrypted PoC | Walrus | [blob](https://walruscan.com/testnet/blob/tRttiPqZ78eQcEEq2V1bkAxedZegWlzQLId73nr7HTY) | [blob](https://walruscan.com/testnet/blob/fR60GLtMBE2WAnRheUAfK-bzWGOoP5VMspEPRBI-gHI) |
| PoC access rule (`PocBox`) | Sui | [object](https://suiscan.xyz/testnet/object/0xff80ac59b25371b2bb0cd441d339f021cb75e8a5d9e1103eaad7c3b784cd0420) | [object](https://suiscan.xyz/testnet/object/0xa3acf8fc7021cf872063cec4d4816278b8992e6a7de78cc1ea545cfabd310436) |
| Job opened with a bond | Arc | [tx](https://explorer.testnet.arc.io/tx/0xb6669ba91439f773bcdcff98975824ea58870c665dd4243a293b19054fb0ea7b) | [tx](https://explorer.testnet.arc.io/tx/0xf1a23191aadde960cd1a96303938016b11b09ad00af2ac9bc1b202e659960668) |
| Verdict signed by the enclave | Arc | [tx, pass](https://explorer.testnet.arc.io/tx/0x8e59a8f5d51fe80d277b5edf3b490d7a175b748faf817247c082b6565e7c6ae8) | [tx, fail](https://explorer.testnet.arc.io/tx/0x141fdd5889a0204d0e26545e426c52d4149c6395a3ab6640453c570a2d039b04) |
| Payout in USDC, or bond lost | Arc | [tx](https://explorer.testnet.arc.io/tx/0xe90aa162a7492d44a7dc2f3079e501f55f7216195295cd5c594f4ca07251f2b6) | [tx](https://explorer.testnet.arc.io/tx/0x4e45d5f4c0eec4f808cb2fd66df7025e2d0a7e7f32354cd200c883e6e40800e7) |
| Project gets the key (Seal access) | Sui | [tx](https://suiscan.xyz/testnet/tx/6bkenUwqyDXwVGXQviBYZ36WaYbqwf6FeBBmMSAMoNGe) | not given: the PoC stays sealed |
| Public verdict record, no PoC inside | Walrus via Morse | [blob](https://walruscan.com/testnet/blob/UqnWP8a7_FiO2yUXD1A_mXez0ZSs4tvHR8u0kTl_2n0) | [blob](https://walruscan.com/testnet/blob/GlRmP6EykjNWnjEDyrHmjfE5v5ZDueZmotypz--uOG8) |
| Check it yourself | Web | [/verify?job=10](https://blindpoc.wipdev.xyz/verify?job=10) | [/verify?job=9](https://blindpoc.wipdev.xyz/verify?job=9) |

### The enclave running today

| Step | Chain | Link |
| --- | --- | --- |
| Sui packages published, made immutable | Sui | [`enclave`](https://suiscan.xyz/testnet/tx/2LhcPJF13pLYq8fkFdTdRgKDSZ1atSyvvxuEFtGjPqa1), [`blindpoc_spike`](https://suiscan.xyz/testnet/tx/NS6eGtZt2o3tNQDXnZcxqpRc5FWQ629B2jKVBvgARcn), [`blindpoc_poc`](https://suiscan.xyz/testnet/tx/3ysFdvYDWeQqsLgSm2qpytgYXVZifX6vm5VqV25aouGJ) |
| Expected code fingerprint (PCRs) set | Sui | [tx](https://suiscan.xyz/testnet/tx/7MH4rjWnQZarhZrLedtAD2cvG19mEet5zMaaPnnaTTGv) |
| Enclave registered from its Nitro attestation | Sui | [tx](https://suiscan.xyz/testnet/tx/6dXrxM5tMRyiyTCgYuq3JNAXVY827VZLvqcWaKksAGm6) |
| Enclave's Arc signing address bound to that attestation | Sui | [tx](https://suiscan.xyz/testnet/tx/B9EbyE59r1iYsy5vtVpsTHrLvyVGF8gCz5iNkiET3jF9) |
| Arc signer rotated to the new enclave after a 600 s delay | Arc | [proposed](https://explorer.testnet.arc.io/tx/0xc6d592c5c3462bb92b11ec707ee5b5860c19278a2698ac309da0ec4224fd3967), [applied](https://explorer.testnet.arc.io/tx/0x62677913ff87c18ad0d644ffa76e091dc52475ec8a4bcd6a41e08a14c07446b0) |

## Contracts

### Arc Testnet (chain id 5042002), Solidity

The three deployed contracts are verified with an exact match on Sourcify and on the Arc
explorer: the bytecode on chain compiles from the code in this repository.

| Contract | Role | Address |
| --- | --- | --- |
| `BountyPool` | The bounty: holds payout, bonds and fees. Any researcher opens a job without the owner's permission; what is left goes back to the owner | [`0x65a94ed2acf73a5f00065f52be28e7c6a7eb16ff`](https://explorer.testnet.arc.io/address/0x65a94ed2acf73a5f00065f52be28e7c6a7eb16ff?tab=contract) ([Sourcify](https://repo.sourcify.dev/5042002/0x65a94ed2acf73a5f00065f52be28e7c6a7eb16ff)) |
| `AgenticEscrow` | ERC-8183 job escrow with no owner, fees or upgrades; pays the researcher on a passing verdict | [`0x1dcc28e52088280a121a5e4101b6b8a16696caa2`](https://explorer.testnet.arc.io/address/0x1dcc28e52088280a121a5e4101b6b8a16696caa2?tab=contract) ([Sourcify](https://repo.sourcify.dev/5042002/0x1dcc28e52088280a121a5e4101b6b8a16696caa2)) |
| `BlindEvaluator` | ERC-8183 evaluator; settles a job only on an EIP-712 verdict signed by the enclave's key | [`0x0a5045e0159d0774aed3ec9ac44789d91c5fafbe`](https://explorer.testnet.arc.io/address/0x0a5045e0159d0774aed3ec9ac44789d91c5fafbe?tab=contract) ([Sourcify](https://repo.sourcify.dev/5042002/0x0a5045e0159d0774aed3ec9ac44789d91c5fafbe)) |
| `VulnerableVault` | Demo target, broken on purpose. Bounty targets are not deployed on Arc: the evaluator deploys them from their compiled code inside its own EVM | [`contracts/src/VulnerableVault.sol`](contracts/src/VulnerableVault.sol) |

### Sui Testnet, Move (immutable: no upgrades)

| Package | Modules | Role | Package id |
| --- | --- | --- | --- |
| `blindpoc_poc` | `poc_box`, `enclave_seed` | Seal rule of each PoC (the enclave first, the project only after payment), and the rule that lets only the same enclave image recover its key after a restart | [`0x6e74…07e2`](https://suiscan.xyz/testnet/object/0x6e748422541a18eabfdfeaddf782933fe4859da00be0bdb8f3b1adb1bba007e2) |
| `blindpoc_spike` | `blindpoc_spike` | Binds the attested enclave to its signing address on Arc | [`0x74fa…e306`](https://suiscan.xyz/testnet/object/0x74fa82a939acc9871f3bd51b03b1aa57ab5023d0f2e0db0bc619d19431e5e306) |
| `enclave` | `enclave` | Enclave registry from the [Nautilus template](https://github.com/MystenLabs/nautilus): expected PCRs and the enclave's key from its attestation | [`0xb04d…417c`](https://suiscan.xyz/testnet/object/0xb04dc441c8e464ce7f172ac803edbc26c2e38c10e6ecec9d824c69ca47cd417c) |

`enclave/move/` also holds `seal-policy`, `twitter-example` and `weather-example` from the
Nautilus template. BlindPoC does not use them.

## Trust model and known limits

- **The evaluator is trusted while the PoC is secret.** It is the `evaluator` role of ERC-8183.
  Its key lives only inside the attested enclave, and anyone can compare the enclave's code
  fingerprint on Sui with an image built from this repository.
- **The evaluator admin can rotate a signer after a 600 second delay.** It cannot read a PoC, but
  a rotated key could cast a false verdict on jobs not yet voted.
- **A project can fill its own bounty with fake submissions.** It only blocks its own bounty and
  cannot take anyone else's funds.
- **The public verdict shows the shape of the exploit:** gas and result per step, and the
  balances measured. Never the PoC itself.
- **A PoC is at most 192 KiB** ([`poc-format.ts`](packages/core/src/runner/poc-format.ts)).
- **Enclave restarts.** The enclave keeps its identity across a restart: its key seed is sealed
  with Seal to its own code fingerprint. This is covered by tests; the live restart on the
  deployed enclave has not been run yet.
- **Storage is sponsored.** The site pays for storing each PoC on Walrus during this stage.
- **Testnet only.** Nautilus itself says it has not been audited, and our contracts have had no
  external audit. See [Why testnet](#why-testnet).

## Why testnet

BlindPoC runs on Arc Testnet, Sui Testnet and Walrus Testnet. The contracts and the enclave would
deploy the same way on mainnet, but two pieces of the stack are not open to us there yet:

- **Seal key servers.** On mainnet, Seal decryption goes through verified commercial key server
  providers, or the Mysten committee with an Enoki API key
  ([Seal pricing](https://docs.sui.io/sui-stack/seal/pricing)). Each needs an agreement with the
  provider.
- **Morse on Walrus Mainnet.** Morse pins no Seal operator on Walrus Mainnet, because every one
  there is commercial ([Morse mainnet](https://docs.morsecms.xyz/mainnet.html)).

Moving to mainnet means getting Seal key server access, pointing the configuration at the mainnet
packages and running an external audit of the contracts first.

## How it was checked

Counted on 2026-12-12, all passing:

- Arc contracts: 95 Foundry tests, including fuzz tests (1,000 runs) and invariant tests
  (500 runs of 100 calls).
- Sui Move packages: 30 tests (`blindpoc_poc` 24, `blindpoc_spike` 3, `enclave` 3).
- `packages/core`: 63 tests. `packages/evaluator-host`: 73 tests. `apps/web`: 191 tests.
- Enclave (Rust): 35 tests, plus parity fixtures shared with `packages/core`
  ([`enclave/parity`](enclave/parity)), so the browser and the enclave judge a PoC the same way.
- End to end with real wallets on Arc Testnet: jobs 8, 9 and 10 above.

Deeper checks on the contract code that is deployed today, in internal audits (no external audit
yet):

- **Mutation testing on Arc** (`forge test --mutate`, Foundry 1.9.0): every small change to the
  code (a flipped condition, a removed check) must make a test fail.

  | Contract | Mutants caught | Score |
  | --- | --- | --- |
  | `BlindEvaluator` | 288 of 341 | 84.5% |
  | `BountyPool` | 451 of 527 | 85.6% |
  | `AgenticEscrow` | 164 of 201 | 81.6% |

  Most survivors are equivalent mutants (for example `== 0` turned into `<= 0` on an unsigned
  number); none of them revealed a bug.
- **Formal verification on Arc** with Halmos: 8 of 8 properties hold, including the exact fee
  split and that a signer rotation never allows two votes for the same slot.
- **Static analysis on Arc** with Slither: every result reviewed.
- **Mutation testing on Sui**, by hand, since no Move mutation tool was available: each check in
  `poc_box` and `enclave_seed` was removed or inverted. Every check on who may decrypt is caught
  by a test. The checks that read the enclave's attestation have no test, because they need a
  real AWS attestation document.

## Run it

Requirements: Node 24 and pnpm 11 (`corepack enable`), and Foundry (`forge`).

```bash
git clone --recurse-submodules https://github.com/JaDi03/blindpoc.git
cd blindpoc
pnpm install
pnpm lint
pnpm typecheck
pnpm build
pnpm test
```

Contracts alone: `cd contracts && forge test`.

### Deploy the web

The web runs in Docker behind Caddy, which gets an HTTPS certificate for your domain. You need a
Linux server with Docker Engine, the
[Docker Compose v2 plugin and buildx](https://docs.docker.com/compose/install/linux/) (Amazon
Linux 2023 ships Docker without them), ports 80 and 443 open, and your domain's A record
pointing at the server:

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

## Project structure

```
blindpoc/
├── contracts/                 Solidity on Arc (Foundry)
│   └── src/
│       ├── BountyPool.sol         the bounty: payout, bonds and fees; anyone opens a job
│       ├── AgenticEscrow.sol      ERC-8183 job escrow: pays the researcher on a passing verdict
│       ├── BlindEvaluator.sol     ERC-8183 evaluator: settles only on the enclave's signed verdict
│       └── VulnerableVault.sol    demo target, broken on purpose
├── packages/
│   ├── core/                  shared by the browser, the host and the web
│   │   └── src/
│   │       ├── runner/            the EVM run of a PoC and the bounty rule format
│   │       ├── arc/               Arc contract ABIs and client
│   │       ├── sui/               enclave attestation check and the PoC's Seal identity
│   │       ├── clients/           owner and researcher actions on Arc
│   │       ├── verdict.ts         the verdict and its public step trace, without the PoC
│   │       └── verdict-artifact.ts  the public verdict record stored on Walrus
│   └── evaluator-host/        the service next to the enclave on EC2
│       └── src/
│           ├── service.ts         watches Arc for jobs, feeds the enclave, sends its votes
│           ├── handover.ts        gives the project access to a paid PoC on Sui
│           ├── verdict-publisher.ts  stores the public verdict record on Walrus through Morse
│           ├── seed.ts            keeps the enclave's sealed key seed across restarts
│           └── spend-guard.ts     daily cap on what the host wallet spends
├── enclave/                   the Nautilus enclave (AWS Nitro)
│   ├── src/nautilus-server/src/apps/blindpoc-evaluator/
│   │                          decrypts with Seal, runs the PoC, signs the verdict (Rust)
│   ├── move/                  Sui Move packages
│   │   ├── blindpoc-poc/          poc_box (each PoC's Seal rule) and enclave_seed
│   │   ├── blindpoc-spike/        binds the attested enclave to its Arc signing address
│   │   └── enclave/               enclave registry from the Nautilus template
│   └── parity/                fixtures that keep the enclave and packages/core in step
├── apps/web/                  the site (Next.js)
│   ├── src/app/
│   │   ├── page.tsx               home page
│   │   ├── pools/                 open bounties, one bounty, create a bounty
│   │   ├── projects/              the project's panel: its bounties and their submissions
│   │   ├── researchers/           the researcher's start page
│   │   ├── submit/                build, try and send a PoC, encrypted in the browser
│   │   ├── me/                    the researcher's submissions
│   │   └── verify/                public check of a verdict, no wallet
│   ├── src/server/            Arc index, bounty rules and PoC storage on Walrus
│   └── deploy/Caddyfile       HTTPS in front of the web
├── docs/                      the diagram and the operations runbook
└── docker-compose.yml         the web and Caddy
```

## License

MIT
