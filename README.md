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

## Requirements

- Node 24 and pnpm 11 (`corepack enable`)
- Foundry (`forge`)

## Check

```bash
git clone --recurse-submodules <repo-url>
cd blindpoc
pnpm install
pnpm lint
pnpm typecheck
pnpm build
```

## License

MIT
