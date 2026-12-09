"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { cx } from "../lib/cx.ts";
import styles from "./SiteHeader.module.css";

const NAV_ITEMS = [
  { href: "/", label: "Overview" },
  { href: "/pools", label: "Pools" },
  { href: "/submit", label: "Submit" },
  { href: "/verify", label: "Verify" },
  { href: "/me", label: "Mine" },
] as const;

export function SiteHeader() {
  const pathname = usePathname();

  return (
    <header className={styles.header}>
      <div className={styles.inner}>
        <Link href="/" className={styles.brand}>
          BlindPoC
        </Link>
        <nav aria-label="Primary" className={styles.nav}>
          {NAV_ITEMS.map((item) => {
            const isActive =
              item.href === "/"
                ? pathname === "/"
                : pathname.startsWith(item.href);
            return (
              <Link
                key={item.href}
                href={item.href}
                aria-current={isActive ? "page" : undefined}
                className={cx(
                  styles.navLink,
                  isActive && styles.navLinkActive,
                )}
              >
                {item.label}
              </Link>
            );
          })}
        </nav>
      </div>
    </header>
  );
}
