/** True when the connected wallet owns the bounty; false with no wallet, since the page cannot know who is reading. */
export function isPoolOwner(owner: string, account: string | undefined): boolean {
  return owner.toLowerCase() === account?.toLowerCase();
}

/** The pools whose owner is the connected wallet, in the order given. */
export function poolsOwnedBy<T extends { readonly owner: string }>(pools: readonly T[], account: string | undefined): T[] {
  return pools.filter((pool) => isPoolOwner(pool.owner, account));
}
