import type { Metadata } from "next";
import type { ReactNode } from "react";
import { SiteHeader } from "../components/SiteHeader.tsx";
import "./globals.css";

export const metadata: Metadata = {
  title: "BlindPoC: Verifiable Bug Bounty Escrow",
  description:
    "Encrypted exploit evaluation on Arc Testnet and Walrus/Seal with deterministic EIP-712 verdicts.",
};

export default function RootLayout({ children }: { children: ReactNode }) {
  return (
    <html lang="en">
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
