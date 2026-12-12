export const AGENTIC_ESCROW_ABI = [
  {
    type: "function",
    name: "paymentToken",
    stateMutability: "view",
    inputs: [],
    outputs: [{ name: "", type: "address" }],
  },
  {
    type: "function",
    name: "jobCount",
    stateMutability: "view",
    inputs: [],
    outputs: [{ name: "", type: "uint256" }],
  },
  {
    type: "function",
    name: "getJob",
    stateMutability: "view",
    inputs: [{ name: "jobId", type: "uint256" }],
    outputs: [
      {
        name: "",
        type: "tuple",
        components: [
          { name: "id", type: "uint256" },
          { name: "client", type: "address" },
          { name: "provider", type: "address" },
          { name: "evaluator", type: "address" },
          { name: "description", type: "string" },
          { name: "budget", type: "uint256" },
          { name: "expiredAt", type: "uint256" },
          { name: "status", type: "uint8" },
          { name: "hook", type: "address" },
          { name: "deliverable", type: "bytes32" },
          { name: "fundedAt", type: "uint256" },
        ],
      },
    ],
  },
  {
    type: "function",
    name: "submit",
    stateMutability: "nonpayable",
    inputs: [
      { name: "jobId", type: "uint256" },
      { name: "deliverable", type: "bytes32" },
      { name: "optParams", type: "bytes" },
    ],
    outputs: [],
  },
  {
    type: "function",
    name: "claimRefund",
    stateMutability: "nonpayable",
    inputs: [{ name: "jobId", type: "uint256" }],
    outputs: [],
  },
  {
    type: "event",
    name: "JobSubmitted",
    inputs: [
      { name: "jobId", type: "uint256", indexed: true },
      { name: "provider", type: "address", indexed: true },
      { name: "deliverable", type: "bytes32", indexed: false },
    ],
  },
  {
    type: "event",
    name: "JobCompleted",
    inputs: [
      { name: "jobId", type: "uint256", indexed: true },
      { name: "evaluator", type: "address", indexed: true },
      { name: "reason", type: "bytes32", indexed: false },
    ],
  },
  {
    type: "event",
    name: "JobRejected",
    inputs: [
      { name: "jobId", type: "uint256", indexed: true },
      { name: "rejector", type: "address", indexed: true },
      { name: "reason", type: "bytes32", indexed: false },
    ],
  },
] as const;

export const BLIND_EVALUATOR_ABI = [
  {
    type: "function",
    name: "escrow",
    stateMutability: "view",
    inputs: [],
    outputs: [{ name: "", type: "address" }],
  },
  {
    type: "function",
    name: "threshold",
    stateMutability: "view",
    inputs: [],
    outputs: [{ name: "", type: "uint256" }],
  },
  {
    type: "function",
    name: "signerCount",
    stateMutability: "view",
    inputs: [],
    outputs: [{ name: "", type: "uint256" }],
  },
  {
    type: "function",
    name: "signerSlot",
    stateMutability: "view",
    inputs: [{ name: "account", type: "address" }],
    outputs: [{ name: "", type: "uint256" }],
  },
  {
    type: "function",
    name: "isSigner",
    stateMutability: "view",
    inputs: [{ name: "account", type: "address" }],
    outputs: [{ name: "", type: "bool" }],
  },
  {
    type: "function",
    name: "slotHasVoted",
    stateMutability: "view",
    inputs: [
      { name: "jobId", type: "uint256" },
      { name: "slot", type: "uint256" },
    ],
    outputs: [{ name: "", type: "bool" }],
  },
  {
    type: "function",
    name: "hasVoted",
    stateMutability: "view",
    inputs: [
      { name: "jobId", type: "uint256" },
      { name: "signer", type: "address" },
    ],
    outputs: [{ name: "", type: "bool" }],
  },
  {
    type: "function",
    name: "settledKey",
    stateMutability: "view",
    inputs: [{ name: "jobId", type: "uint256" }],
    outputs: [{ name: "", type: "bytes32" }],
  },
  {
    type: "function",
    name: "majorityPayouts",
    stateMutability: "view",
    inputs: [{ name: "jobId", type: "uint256" }],
    outputs: [{ name: "", type: "address[]" }],
  },
  {
    type: "function",
    name: "voteBySig",
    stateMutability: "nonpayable",
    inputs: [
      {
        name: "verdict",
        type: "tuple",
        components: [
          { name: "jobId", type: "uint256" },
          { name: "deliverable", type: "bytes32" },
          { name: "descriptionHash", type: "bytes32" },
          { name: "pass", type: "bool" },
          { name: "verdictHash", type: "bytes32" },
        ],
      },
      { name: "signature", type: "bytes" },
    ],
    outputs: [],
  },
  {
    type: "function",
    name: "recordHandoverBySig",
    stateMutability: "nonpayable",
    inputs: [
      {
        name: "handover",
        type: "tuple",
        components: [
          { name: "jobId", type: "uint256" },
          { name: "suiDigest", type: "bytes32" },
        ],
      },
      { name: "signature", type: "bytes" },
    ],
    outputs: [],
  },
  {
    type: "function",
    name: "proposeRotation",
    stateMutability: "nonpayable",
    inputs: [
      { name: "oldSigner", type: "address" },
      { name: "newSigner", type: "address" },
      { name: "newPayout", type: "address" },
      { name: "attestationDigest", type: "bytes32" },
    ],
    outputs: [],
  },
  {
    type: "function",
    name: "applyRotation",
    stateMutability: "nonpayable",
    inputs: [],
    outputs: [],
  },
] as const;

export const BOUNTY_POOL_ABI = [
  {
    type: "function",
    name: "poolCount",
    stateMutability: "view",
    inputs: [],
    outputs: [{ name: "", type: "uint256" }],
  },
  {
    type: "function",
    name: "pools",
    stateMutability: "view",
    inputs: [{ name: "poolId", type: "uint256" }],
    outputs: [
      { name: "owner", type: "address" },
      { name: "specHash", type: "bytes32" },
      { name: "payout", type: "uint256" },
      { name: "bond", type: "uint256" },
      { name: "evaluationFee", type: "uint256" },
      { name: "funds", type: "uint256" },
      { name: "feeFunds", type: "uint256" },
      { name: "endTime", type: "uint64" },
      { name: "jobDuration", type: "uint32" },
      { name: "maxWinners", type: "uint16" },
      { name: "winners", type: "uint16" },
      { name: "active", type: "uint16" },
    ],
  },
  {
    type: "function",
    name: "entries",
    stateMutability: "view",
    inputs: [{ name: "jobId", type: "uint256" }],
    outputs: [
      { name: "poolId", type: "uint256" },
      { name: "whitehat", type: "address" },
      { name: "bond", type: "uint256" },
      { name: "fee", type: "uint256" },
      { name: "released", type: "bool" },
    ],
  },
  {
    type: "function",
    name: "claimable",
    stateMutability: "view",
    inputs: [{ name: "account", type: "address" }],
    outputs: [{ name: "", type: "uint256" }],
  },
  {
    type: "function",
    name: "createPool",
    stateMutability: "nonpayable",
    inputs: [
      { name: "specHash", type: "bytes32" },
      { name: "specUri", type: "string" },
      { name: "payout", type: "uint256" },
      { name: "maxWinners", type: "uint256" },
      { name: "endTime", type: "uint256" },
      { name: "jobDuration", type: "uint256" },
      { name: "bond", type: "uint256" },
      { name: "evaluationFee", type: "uint256" },
      { name: "feeBudget", type: "uint256" },
    ],
    outputs: [{ name: "poolId", type: "uint256" }],
  },
  {
    type: "function",
    name: "open",
    stateMutability: "nonpayable",
    inputs: [{ name: "poolId", type: "uint256" }],
    outputs: [{ name: "jobId", type: "uint256" }],
  },
  {
    type: "function",
    name: "release",
    stateMutability: "nonpayable",
    inputs: [{ name: "jobId", type: "uint256" }],
    outputs: [],
  },
  {
    type: "function",
    name: "claim",
    stateMutability: "nonpayable",
    inputs: [],
    outputs: [],
  },
  {
    type: "function",
    name: "topUpFees",
    stateMutability: "nonpayable",
    inputs: [
      { name: "poolId", type: "uint256" },
      { name: "amount", type: "uint256" },
    ],
    outputs: [],
  },
  {
    type: "function",
    name: "withdraw",
    stateMutability: "nonpayable",
    inputs: [{ name: "poolId", type: "uint256" }],
    outputs: [],
  },
  {
    type: "event",
    name: "FeesToppedUp",
    inputs: [
      { name: "poolId", type: "uint256", indexed: true },
      { name: "payer", type: "address", indexed: true },
      { name: "amount", type: "uint256", indexed: false },
    ],
  },
  {
    type: "event",
    name: "Withdrawn",
    inputs: [
      { name: "poolId", type: "uint256", indexed: true },
      { name: "owner", type: "address", indexed: true },
      { name: "amount", type: "uint256", indexed: false },
    ],
  },
  {
    type: "event",
    name: "PoolCreated",
    inputs: [
      { name: "poolId", type: "uint256", indexed: true },
      { name: "owner", type: "address", indexed: true },
      { name: "specHash", type: "bytes32", indexed: false },
      { name: "specUri", type: "string", indexed: false },
      { name: "payout", type: "uint256", indexed: false },
      { name: "maxWinners", type: "uint256", indexed: false },
      { name: "endTime", type: "uint256", indexed: false },
      { name: "jobDuration", type: "uint256", indexed: false },
      { name: "bond", type: "uint256", indexed: false },
      { name: "evaluationFee", type: "uint256", indexed: false },
      { name: "feeBudget", type: "uint256", indexed: false },
    ],
  },
  {
    type: "event",
    name: "EntryOpened",
    inputs: [
      { name: "poolId", type: "uint256", indexed: true },
      { name: "jobId", type: "uint256", indexed: true },
      { name: "whitehat", type: "address", indexed: true },
    ],
  },
  {
    type: "event",
    name: "EntryReleased",
    inputs: [
      { name: "poolId", type: "uint256", indexed: true },
      { name: "jobId", type: "uint256", indexed: true },
      { name: "status", type: "uint8", indexed: false },
    ],
  },
  {
    type: "event",
    name: "Claimed",
    inputs: [
      { name: "account", type: "address", indexed: true },
      { name: "amount", type: "uint256", indexed: false },
    ],
  },
] as const;

export const MULTICALL3_FROM_ABI = [
  {
    type: "function",
    name: "aggregate3",
    stateMutability: "payable",
    inputs: [
      {
        name: "calls",
        type: "tuple[]",
        components: [
          { name: "target", type: "address" },
          { name: "allowFailure", type: "bool" },
          { name: "callData", type: "bytes" },
        ],
      },
    ],
    outputs: [
      {
        name: "returnData",
        type: "tuple[]",
        components: [
          { name: "success", type: "bool" },
          { name: "returnData", type: "bytes" },
        ],
      },
    ],
  },
] as const;
