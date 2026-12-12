const HEX = "0123456789abcdef";

/** Rows of random hex in groups of 8, drawn behind the home headline to stand for a PoC nobody can read. */
export function cipherRows(count: number, length: number, random: () => number = Math.random): string[] {
  return Array.from({ length: count }, () => {
    let row = "";
    for (let i = 0; i < length; i++) row += HEX.charAt(Math.floor(random() * 16));
    return row.replace(/(.{8})(?=.)/g, "$1 ");
  });
}
