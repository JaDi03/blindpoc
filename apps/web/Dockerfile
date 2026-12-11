# The BlindPoC web, built from the whole workspace (it depends on @blindpoc/core).
# Build from the repository root: docker compose builds it with the root as context.
FROM node:24-bookworm-slim@sha256:115c0283a4266dd3efe6c0cd3841738842d8fd66fb8b4fd2eebbaee2ff7d27b8

RUN npm install -g pnpm@11.2.2
WORKDIR /app
COPY . .
RUN pnpm install --frozen-lockfile

# Public chain values the build copies into the browser bundle; never pass a secret here.
ARG ARC_CHAIN_ID
ARG USDC_ADDRESS
ARG MULTICALL3_FROM_ADDRESS
ARG ESCROW_ADDRESS
ARG BLIND_EVALUATOR_ADDRESS
ARG BOUNTY_POOL_ADDRESS
ARG SUI_NETWORK
ARG SUI_POC_BOX_PACKAGE_ID
ARG SEAL_KEY_SERVER_IDS
ARG SEAL_THRESHOLD
ARG SUI_ENCLAVE_PACKAGE_ID
ARG SUI_APP_PACKAGE_ID
ARG SUI_ENCLAVE_MODULE
ARG SUI_APP_MODULE
ARG SUI_APP_TYPE
ARG SUI_ENCLAVE_CONFIG_ID
ARG ENCLAVE_PCR0
ARG ENCLAVE_PCR1
ARG ENCLAVE_PCR2
RUN pnpm --filter @blindpoc/core build && pnpm --filter @blindpoc/web build

RUN mkdir -p /app/apps/web/.data && chown -R node:node /app/apps/web/.data /app/apps/web/.next
USER node
WORKDIR /app/apps/web
ENV NODE_ENV=production
EXPOSE 3000
CMD ["node_modules/.bin/next", "start", "-p", "3000", "-H", "0.0.0.0"]
