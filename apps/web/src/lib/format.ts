import { toBase58 } from "@mysten/sui/utils";
import { formatUnits, hexToBytes, type Hex } from "viem";

export function formatUsdc(amount: bigint, decimals: number): string {
  return `${formatUnits(amount, decimals)} USDC`;
}

const DATE_FORMAT = new Intl.DateTimeFormat("en", {
  dateStyle: "medium",
  timeStyle: "short",
  timeZone: "UTC",
});

/** A unix time in seconds as a UTC date, the same for every visitor. */
export function formatUnixTime(seconds: bigint): string {
  return `${DATE_FORMAT.format(new Date(Number(seconds) * 1000))} UTC`;
}

export function shortAddress(address: string): string {
  return address.length <= 14 ? address : `${address.slice(0, 6)}...${address.slice(-4)}`;
}

/** A Sui transaction digest stored on Arc as bytes32, in the base58 form Sui explorers use. */
export function suiDigestFromBytes32(hex: Hex): string {
  return toBase58(hexToBytes(hex));
}
