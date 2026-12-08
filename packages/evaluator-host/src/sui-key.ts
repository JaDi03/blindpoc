import { decodeSuiPrivateKey } from "@mysten/sui/cryptography";
import { Ed25519Keypair } from "@mysten/sui/keypairs/ed25519";

/** Parses a `suiprivkey` Ed25519 key; errors never echo the key, which may be one typo from real. */
export function decodeEd25519SuiKey(raw: string, name: string): Ed25519Keypair {
  let decoded: ReturnType<typeof decodeSuiPrivateKey>;
  try {
    decoded = decodeSuiPrivateKey(raw);
  } catch {
    throw new Error(`${name} is not a valid suiprivkey value`);
  }
  if (decoded.scheme !== "ED25519") {
    throw new Error(`${name} must be an Ed25519 key`);
  }
  return Ed25519Keypair.fromSecretKey(decoded.secretKey);
}
