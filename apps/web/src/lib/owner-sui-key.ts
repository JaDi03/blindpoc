import { Ed25519Keypair } from "@mysten/sui/keypairs/ed25519";
import { concat, hexToBytes, isHex, keccak256, stringToBytes, type Hex } from "viem";

/**
 * The message a pool owner signs with their Arc wallet. The same signature always gives the same
 * Sui key, which is the only key allowed to read the exploits the owner's pools paid for. It does
 * not depend on the site's address, so a pool created on one deployment stays readable on another.
 */
export const OWNER_KEY_MESSAGE = [
  "BlindPoC owner key, version 1, Sui testnet.",
  "",
  "Signing this creates the key that reads the exploits your pools pay for.",
  "It moves no funds and costs no gas.",
  "Only sign this on BlindPoC: anyone with this signature can read your paid exploits.",
].join("\n");

const SEED_DOMAIN = stringToBytes("blindpoc:owner-sui-key:v1");
const SIGNATURE_BYTES = 65;

export class OwnerKeyError extends Error {
  override readonly name = "OwnerKeyError";
}

/** The owner's Sui key from their signature of `OWNER_KEY_MESSAGE`. */
export function ownerKeyFromSignature(signature: Hex): Ed25519Keypair {
  if (!isHex(signature, { strict: true }) || hexToBytes(signature).byteLength !== SIGNATURE_BYTES) {
    throw new OwnerKeyError("The wallet returned a signature in an unexpected format.");
  }
  const seed = hexToBytes(keccak256(concat([SEED_DOMAIN, hexToBytes(signature)])));
  return Ed25519Keypair.fromSecretKey(seed);
}

/**
 * Signs the message twice and derives the key only when both signatures match, so a wallet that
 * signs differently each time cannot register a key its owner could never rebuild.
 */
export async function ownerKeyForNewPool(sign: (message: string) => Promise<Hex>): Promise<Ed25519Keypair> {
  const first = await sign(OWNER_KEY_MESSAGE);
  const second = await sign(OWNER_KEY_MESSAGE);
  if (first.toLowerCase() !== second.toLowerCase()) {
    throw new OwnerKeyError(
      "This wallet signs the same message differently each time, so it could not rebuild your key later. Use a wallet such as MetaMask or Rabby.",
    );
  }
  return ownerKeyFromSignature(first);
}
