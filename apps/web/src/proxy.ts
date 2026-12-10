import { NextResponse, type NextRequest } from "next/server";
import { nonceRequest } from "./lib/csp.ts";

// every page response gets its own nonce; Next adds it to the scripts it renders
export function proxy(request: NextRequest): NextResponse {
  const { headers, csp } = nonceRequest(request.headers, process.env.NODE_ENV === "development");
  const response = NextResponse.next({ request: { headers } });
  response.headers.set("Content-Security-Policy", csp);
  return response;
}

export const config = {
  matcher: [
    {
      source: "/((?!api|_next/static|_next/image|favicon.ico|icon.svg|brand/).*)",
      missing: [
        { type: "header", key: "next-router-prefetch" },
        { type: "header", key: "purpose", value: "prefetch" },
      ],
    },
  ],
};
