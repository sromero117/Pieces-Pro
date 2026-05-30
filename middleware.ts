/**
 * middleware.ts
 * ══════════════════════════════════════════════════════════════════════════════
 * Middleware Next.js — PiècesPro
 *
 * Responsabilités :
 *   1. Poser le cookie `site_session` (UUID v4) sur toutes les pages/routes
 *      si absent. Ce cookie est la clé d'association session visiteur ↔
 *      session ASWO EED (stockée en base via AswoSession).
 *   2. Protéger les routes /admin/* via vérification du JWT NextAuth.
 *      Redirige vers /admin/login si token absent ou invalide.
 *   3. Protéger les routes /compte/* via vérification du JWT client (jose).
 *      Redirige vers /connexion si token absent ou invalide.
 *
 * Cookie site_session :
 *   - httpOnly, sameSite=lax, path=/
 *   - Durée : 3h (alignée sur les sessions EED)
 *   - Secure en production uniquement
 *
 * Cookie admin (NextAuth) :
 *   - Nom : pp_admin_session (dev) / __Secure-pp_admin_session (prod)
 *   - JWT vérifié avec NEXTAUTH_SECRET
 *
 * Cookie client (jose) :
 *   - Nom : pp_customer_session
 *   - JWT HS256 signé avec NEXTAUTH_SECRET, claim type="customer"
 * ══════════════════════════════════════════════════════════════════════════════
 */

import { NextResponse } from "next/server";
import type { NextRequest } from "next/server";
import { getToken } from "next-auth/jwt";
import { jwtVerify } from "jose";

// ─────────────────────────────────────────────────────────────────────────────
// CONSTANTES
// ─────────────────────────────────────────────────────────────────────────────

const SITE_SESSION_COOKIE  = "site_session";
const SITE_SESSION_MAX_AGE = 3 * 60 * 60; // 3h en secondes

/** Routes publiques qui n'ont pas besoin du cookie de session visiteur. */
const PUBLIC_STATIC_PREFIXES = ["/_next/", "/favicon.ico", "/robots.txt", "/sitemap.xml"];

/** Routes admin publiques (login, erreur) — ne pas protéger. */
const ADMIN_PUBLIC_PATHS = ["/admin/login"];

/** Cookie client (jose JWT). */
const CUSTOMER_COOKIE = "pp_customer_session";

// ─────────────────────────────────────────────────────────────────────────────
// HELPER : générer un UUID v4
// ─────────────────────────────────────────────────────────────────────────────

function generateSiteSessionId(): string {
  if (typeof crypto !== "undefined" && crypto.randomUUID) {
    return crypto.randomUUID();
  }
  return `${Date.now().toString(36)}-${Math.random().toString(36).slice(2)}`;
}

// ─────────────────────────────────────────────────────────────────────────────
// MIDDLEWARE PRINCIPAL
// ─────────────────────────────────────────────────────────────────────────────

export async function middleware(request: NextRequest): Promise<NextResponse> {
  const { pathname } = request.nextUrl;
  const isProduction = process.env.NODE_ENV === "production";

  // Ignorer les assets statiques Next.js
  if (PUBLIC_STATIC_PREFIXES.some((p) => pathname.startsWith(p))) {
    return NextResponse.next();
  }

  // ── 1. Protection routes /admin/* ────────────────────────────────────────
  if (pathname.startsWith("/admin") && !ADMIN_PUBLIC_PATHS.includes(pathname)) {
    const token = await getToken({
      req:          request,
      secret:       process.env.NEXTAUTH_SECRET,
      cookieName:   "pp_admin_session",
      secureCookie: isProduction,
    });

    if (!token?.adminId) {
      const loginUrl = new URL("/admin/login", request.url);
      loginUrl.searchParams.set("callbackUrl", request.url);
      return NextResponse.redirect(loginUrl);
    }
  }

  // ── 2. Protection routes /api/admin/* ────────────────────────────────────
  if (pathname.startsWith("/api/admin")) {
    const token = await getToken({
      req:          request,
      secret:       process.env.NEXTAUTH_SECRET,
      cookieName:   "pp_admin_session",
      secureCookie: isProduction,
    });

    if (!token?.adminId) {
      return NextResponse.json(
        { error: "UNAUTHORIZED", message: "Authentification admin requise." },
        { status: 401 },
      );
    }
  }

  // ── 3. Protection routes /compte/* ───────────────────────────────────────
  if (pathname.startsWith("/compte")) {
    const rawToken = request.cookies.get(CUSTOMER_COOKIE)?.value;
    let validSession = false;

    if (rawToken) {
      try {
        const secret = process.env.NEXTAUTH_SECRET;
        if (secret) {
          const { payload } = await jwtVerify(
            rawToken,
            new TextEncoder().encode(secret),
          );
          validSession = payload.type === "customer";
        }
      } catch {
        // token invalide ou expiré
      }
    }

    if (!validSession) {
      const loginUrl = new URL("/connexion", request.url);
      loginUrl.searchParams.set("callbackUrl", pathname);
      return NextResponse.redirect(loginUrl);
    }
  }

  // ── 4. Cookie site_session ────────────────────────────────────────────────
  const response      = NextResponse.next();
  const existingSession = request.cookies.get(SITE_SESSION_COOKIE)?.value;

  response.cookies.set(SITE_SESSION_COOKIE, existingSession ?? generateSiteSessionId(), {
    httpOnly: true,
    sameSite: "lax",
    path:     "/",
    maxAge:   SITE_SESSION_MAX_AGE,
    secure:   isProduction,
  });

  return response;
}

// ─────────────────────────────────────────────────────────────────────────────
// MATCHER
// ─────────────────────────────────────────────────────────────────────────────

export const config = {
  matcher: [
    "/((?!_next/static|_next/image|favicon\\.ico|.*\\.(?:svg|png|jpg|jpeg|gif|webp|ico|woff|woff2|ttf|eot)$).*)",
  ],
};
