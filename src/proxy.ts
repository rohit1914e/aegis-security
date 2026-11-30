import { NextResponse, type NextRequest } from "next/server";

// Optimistic gate only; every page, action and route checks the session and role against the database.
export function proxy(request: NextRequest) {
  if (!request.cookies.has("aegis_session")) {
    const url = request.nextUrl.clone();
    url.pathname = "/login";
    url.search = `?next=${encodeURIComponent(request.nextUrl.pathname + request.nextUrl.search)}`;
    return NextResponse.redirect(url);
  }
  return NextResponse.next();
}

export const config = { matcher: ["/w/:path*", "/onboarding"] };
