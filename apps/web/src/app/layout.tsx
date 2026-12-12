import type { Metadata } from "next";
import { headers } from "next/headers";
import { connection } from "next/server";
import type { ReactNode } from "react";
import { SiteHeader } from "../components/SiteHeader.tsx";
import { THEME_BOOT_SCRIPT } from "../lib/theme.ts";
import "./globals.css";

export const metadata: Metadata = {
  title: "BlindPoC: Verifiable Bug Bounty Escrow",
  description:
    "Bug bounties where nobody reads the exploit before it is paid, and the project cannot refuse to pay a PoC that breaks its contract.",
};

export default async function RootLayout({ children }: { children: ReactNode }) {
  // rendered per request so every page, the 404 included, carries this response's CSP nonce
  await connection();
  const nonce = (await headers()).get("x-nonce") ?? undefined;
  return (
    // the boot script may set data-theme before React hydrates
    <html lang="en" suppressHydrationWarning>
      <head>
        <script nonce={nonce} dangerouslySetInnerHTML={{ __html: THEME_BOOT_SCRIPT }} />
      </head>
      <body>
        <a href="#main-content" className="skipLink">
          Skip to content
        </a>
        <SiteHeader />
        <main id="main-content" className="pageShell" tabIndex={-1}>
          {children}
        </main>
      </body>
    </html>
  );
}
