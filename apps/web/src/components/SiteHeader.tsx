"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { cx } from "../lib/cx.ts";
import styles from "./SiteHeader.module.css";
import { ThemeToggle } from "./ThemeToggle.tsx";

// each zone stays highlighted on the pages of its own path
const NAV_ITEMS = [
  { href: "/", label: "Overview", paths: [] },
  { href: "/projects", label: "For projects", paths: ["/projects", "/pools/new"] },
  { href: "/researchers", label: "For researchers", paths: ["/researchers", "/submit", "/me"] },
  { href: "/verify", label: "Verify", paths: ["/verify"] },
] as const;

function isUnder(pathname: string, path: string): boolean {
  return pathname === path || pathname.startsWith(`${path}/`);
}

export function SiteHeader() {
  const pathname = usePathname();

  return (
    <header className={styles.header}>
      <div className={styles.inner}>
        <Link href="/" className={styles.brand}>
          {/* CSS shows the one that matches the theme in use */}
          <img src="/brand/logo-light.svg" alt="BlindPoC" width={140} height={40} className={cx(styles.logo, styles.logoLight)} />
          <img src="/brand/logo-dark.svg" alt="BlindPoC" width={140} height={40} className={cx(styles.logo, styles.logoDark)} />
        </Link>
        <nav aria-label="Primary" className={styles.nav}>
          {NAV_ITEMS.map((item) => {
            const isActive =
              item.href === "/" ? pathname === "/" : item.paths.some((path) => isUnder(pathname, path));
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
        <div className={styles.tools}>
          <ThemeToggle />
        </div>
      </div>
    </header>
  );
}
