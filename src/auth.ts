import crypto from "node:crypto";
import fsSync from "node:fs";
import type { Express, NextFunction, Request, Response } from "express";
import { renderAuthErrorPage, renderAuthorizePage } from "./auth-page.ts";
import { writeFileAtomicSync } from "./config.ts";
import {
  TOKEN_STORE_PATH,
  type AuthCodeEntry,
  type PersistedAuthState,
  type RegisteredClient,
  type SessionToken,
} from "./types.ts";

export function asString(val: unknown): string | undefined {
  return typeof val === "string" ? val : undefined;
}

export function safeEqual(a: string, b: string): boolean {
  const bufA = Buffer.from(a);
  const bufB = Buffer.from(b);
  return bufA.length === bufB.length && crypto.timingSafeEqual(bufA, bufB);
}

export function sha256Base64Url(input: string): string {
  return crypto.createHash("sha256").update(input).digest("base64url");
}

const LOOPBACK_REDIRECT_HOSTS = new Set(["localhost", "127.0.0.1", "[::1]"]);

export function isValidRedirectUri(uri: unknown): uri is string {
  if (typeof uri !== "string" || uri.includes("#")) return false;
  try {
    const url = new URL(uri);
    if (url.hash !== "" || url.username !== "" || url.password !== "") return false;
    if (url.protocol === "https:") return true;
    if (url.protocol === "http:") {
      return LOOPBACK_REDIRECT_HOSTS.has(url.hostname);
    }
    return false;
  } catch {
    return false;
  }
}

export interface CsrfTokenEntry {
  client_id: string;
  redirect_uri: string;
  code_challenge: string;
  expMs: number;
}

export class AuthStore {
  static readonly MAX_PAIRING_FAILURES = 5;
  static readonly PAIRING_CODE_TTL_MS = 15 * 60 * 1000;
  static readonly CSRF_TOKEN_TTL_MS = 10 * 60 * 1000;
  static readonly REFRESH_TOKEN_TTL_MS = 30 * 24 * 60 * 60 * 1000;
  static readonly ACCESS_TOKEN_ROTATION_GRACE_MS = 30 * 1000;
  static readonly MAX_REGISTERED_CLIENTS = 64;
  static readonly MAX_CSRF_TOKENS = 200;

  public bootPairingCode: string | null = null;
  public bootPairingCodeExpMs: number | null = null;
  private pairingFailures = 0;
  public readonly clients = new Map<string, RegisteredClient>();
  public readonly authCodes = new Map<string, AuthCodeEntry>();
  public readonly csrfTokens = new Map<string, CsrfTokenEntry>();
  public readonly sessions = new Map<string, SessionToken>();
  private readonly rotatedAccessTokens = new Map<string, { sessionId: string; expMs: number }>();

  constructor(private readonly storePath = TOKEN_STORE_PATH) {}

  load(now = Date.now()): void {
    if (!fsSync.existsSync(this.storePath)) return;
    try {
      const raw = JSON.parse(fsSync.readFileSync(this.storePath, "utf8")) as PersistedAuthState;
      for (const [k, v] of Object.entries(raw.clients ?? {})) this.clients.set(k, v);
      let prunedExpired = false;
      for (const s of raw.sessions ?? []) {
        if (s.refreshExpMs !== undefined && s.refreshExpMs <= now) {
          prunedExpired = true;
          continue;
        }
        this.sessions.set(s.id, s);
      }
      if (prunedExpired) {
        this.save();
      }
    } catch (err) {
      console.warn("Warning: could not parse .mcp-tokens.json, starting fresh.", err);
    }
  }

  save(): void {
    const data: PersistedAuthState = {
      clients: Object.fromEntries(this.clients.entries()),
      sessions: [...this.sessions.values()],
    };
    writeFileAtomicSync(this.storePath, JSON.stringify(data, null, 2), 0o600);
  }

  mintPairingCode(ttlMs = AuthStore.PAIRING_CODE_TTL_MS, now = Date.now()): string {
    this.pairingFailures = 0;
    this.bootPairingCode = crypto.randomBytes(18).toString("base64url");
    this.bootPairingCodeExpMs = now + ttlMs;
    return this.bootPairingCode;
  }

  hasActivePairingCode(now = Date.now()): boolean {
    if (!this.bootPairingCode) return false;
    if (this.bootPairingCodeExpMs !== null && this.bootPairingCodeExpMs <= now) {
      this.bootPairingCode = null;
      this.bootPairingCodeExpMs = null;
      return false;
    }
    return true;
  }

  consumePairingCode(candidate: string, now = Date.now()): { ok: boolean; locked?: boolean; expired?: boolean } {
    if (!this.bootPairingCode) return { ok: false };
    if (this.bootPairingCodeExpMs !== null && this.bootPairingCodeExpMs <= now) {
      this.bootPairingCode = null;
      this.bootPairingCodeExpMs = null;
      return { ok: false, expired: true };
    }
    if (safeEqual(candidate, this.bootPairingCode)) {
      this.bootPairingCode = null;
      this.bootPairingCodeExpMs = null;
      this.pairingFailures = 0;
      return { ok: true };
    }
    this.pairingFailures += 1;
    if (this.pairingFailures >= AuthStore.MAX_PAIRING_FAILURES) {
      this.bootPairingCode = null;
      this.bootPairingCodeExpMs = null;
      return { ok: false, locked: true };
    }
    return { ok: false };
  }

  registerClient(client: RegisteredClient): string | null {
    if (this.clients.size >= AuthStore.MAX_REGISTERED_CLIENTS) {
      const activeClientIds = new Set([...this.sessions.values()].map((s) => s.client_id));
      for (const existingId of this.clients.keys()) {
        if (!activeClientIds.has(existingId)) {
          this.clients.delete(existingId);
          if (this.clients.size < AuthStore.MAX_REGISTERED_CLIENTS) break;
        }
      }
      if (this.clients.size >= AuthStore.MAX_REGISTERED_CLIENTS) {
        return null;
      }
    }
    const client_id = `mcp_${crypto.randomBytes(12).toString("hex")}`;
    this.clients.set(client_id, client);
    this.save();
    return client_id;
  }

  issueCsrfToken(
    binding: { client_id: string; redirect_uri: string; code_challenge: string },
    now = Date.now()
  ): string {
    this.pruneExpiredCsrfTokens(now);
    while (this.csrfTokens.size >= AuthStore.MAX_CSRF_TOKENS) {
      const oldest = this.csrfTokens.keys().next().value;
      if (oldest === undefined) break;
      this.csrfTokens.delete(oldest);
    }
    const token = crypto.randomBytes(24).toString("base64url");
    this.csrfTokens.set(token, { ...binding, expMs: now + AuthStore.CSRF_TOKEN_TTL_MS });
    return token;
  }

  validateCsrfToken(
    token: string | undefined,
    expected: { client_id: string; redirect_uri: string; code_challenge: string },
    now = Date.now()
  ): boolean {
    this.pruneExpiredCsrfTokens(now);
    if (!token) return false;
    const entry = this.csrfTokens.get(token);
    if (!entry) return false;
    return (
      entry.expMs > now &&
      entry.client_id === expected.client_id &&
      entry.redirect_uri === expected.redirect_uri &&
      entry.code_challenge === expected.code_challenge
    );
  }

  deleteCsrfToken(token: string | undefined): void {
    if (token) this.csrfTokens.delete(token);
  }

  pruneExpiredCsrfTokens(now = Date.now()): number {
    let removed = 0;
    for (const [token, entry] of this.csrfTokens.entries()) {
      if (entry.expMs <= now) {
        this.csrfTokens.delete(token);
        removed++;
      }
    }
    return removed;
  }

  isRegisteredClientRedirect(client_id: string, redirect_uri: string): boolean {
    const client = this.clients.get(client_id);
    return Boolean(client && client.redirect_uris.includes(redirect_uri));
  }

  pruneExpiredAuthCodes(now = Date.now()): number {
    let removed = 0;
    for (const [code, entry] of this.authCodes.entries()) {
      if (entry.expMs <= now) {
        this.authCodes.delete(code);
        removed++;
      }
    }
    return removed;
  }

  findSessionByAccessToken(token: string, now = Date.now()): SessionToken | undefined {
    for (const s of this.sessions.values()) {
      if (safeEqual(s.access_token, token)) return s;
    }
    let matchedSession: SessionToken | undefined;
    for (const [prevToken, entry] of this.rotatedAccessTokens.entries()) {
      const parent = this.sessions.get(entry.sessionId);
      if (!parent || entry.expMs <= now) {
        this.rotatedAccessTokens.delete(prevToken);
        continue;
      }
      if (safeEqual(prevToken, token)) {
        matchedSession = parent;
      }
    }
    return matchedSession;
  }

  findSessionByRefreshToken(token: string): SessionToken | undefined {
    for (const s of this.sessions.values()) {
      if (safeEqual(s.refresh_token, token)) return s;
    }
    return undefined;
  }

  issueSessionTokens(client_id: string, existingSessionId?: string, nowMs = Date.now()) {
    const access_token = crypto.randomBytes(32).toString("base64url");
    const refresh_token = crypto.randomBytes(32).toString("base64url");
    const expires_in = 3600;
    const now = new Date(nowMs).toISOString();
    const id = existingSessionId ?? `sess_${crypto.randomBytes(4).toString("hex")}`;
    const prev = existingSessionId ? this.sessions.get(existingSessionId) : undefined;

    for (const [prevToken, entry] of this.rotatedAccessTokens.entries()) {
      if (entry.expMs <= nowMs || !this.sessions.has(entry.sessionId)) {
        this.rotatedAccessTokens.delete(prevToken);
      }
    }
    if (prev && prev.expMs > nowMs) {
      // Keep the immediately previous access token valid briefly in memory so
      // concurrent in-flight MCP requests don't fail with 401 during rotation.
      this.rotatedAccessTokens.set(prev.access_token, {
        sessionId: id,
        expMs: Math.min(prev.expMs, nowMs + AuthStore.ACCESS_TOKEN_ROTATION_GRACE_MS),
      });
    }

    this.sessions.set(id, {
      id,
      client_id,
      access_token,
      refresh_token,
      expMs: nowMs + expires_in * 1000,
      refreshExpMs: nowMs + AuthStore.REFRESH_TOKEN_TTL_MS,
      createdAt: prev?.createdAt ?? now,
      lastUsedAt: now,
    });
    this.save();
    return { access_token, refresh_token, token_type: "Bearer", expires_in };
  }
}

export function extractTokenClientId(req: Pick<Request, "headers" | "body">): string | undefined {
  const fromBody = asString(req.body?.client_id)?.trim();
  if (fromBody) return fromBody;

  const auth = asString(req.headers?.authorization);
  if (!auth) return undefined;
  const match = /^Basic\s+(.+)$/i.exec(auth.trim());
  if (!match) return undefined;

  try {
    const decoded = Buffer.from(match[1]!.trim(), "base64").toString("utf8");
    const colonIdx = decoded.indexOf(":");
    const rawUser = colonIdx >= 0 ? decoded.slice(0, colonIdx) : decoded;
    if (!rawUser) return undefined;
    try {
      const unescaped = decodeURIComponent(rawUser.replace(/\+/g, " ")).trim();
      return unescaped || undefined;
    } catch {
      const trimmed = rawUser.trim();
      return trimmed || undefined;
    }
  } catch {
    return undefined;
  }
}

export function extractClientIp(
  req: Pick<Request, "headers" | "ip" | "socket">,
  trustCloudflare = false
): string {
  if (trustCloudflare) {
    const cfIp = asString(req.headers["cf-connecting-ip"])?.trim();
    if (cfIp) return cfIp;
  }

  const forwarded = asString(req.headers["x-forwarded-for"]);
  if (forwarded) {
    const parts = forwarded
      .split(",")
      .map((p) => p.trim())
      .filter(Boolean);
    if (parts.length > 0) {
      // Use the right-most entry appended by the reverse proxy/tunnel rather than
      // the client-spoofable left-most value.
      return parts[parts.length - 1]!;
    }
  }

  return req.ip || req.socket?.remoteAddress || "unknown";
}

export function applyOAuthSecurityHeaders(_req: Request, res: Response, next: NextFunction): void {
  res.set({
    "X-Frame-Options": "DENY",
    "Content-Security-Policy": "frame-ancestors 'none'",
    "Cache-Control": "no-store",
    Pragma: "no-cache",
    "Referrer-Policy": "no-referrer",
    "X-Content-Type-Options": "nosniff",
  });
  next();
}

export function createAuthorizeRateLimiter(maxAttempts = 10, windowMs = 60_000, trustCloudflare = false) {
  return createIpRateLimiter(maxAttempts, windowMs, "html", trustCloudflare);
}

export function createIpRateLimiter(
  maxAttempts = 10,
  windowMs = 60_000,
  responseFormat: "html" | "json" = "html",
  trustCloudflare = false
) {
  const buckets = new Map<string, { count: number; resetMs: number }>();
  const MAX_BUCKETS = 1024;

  const pruneBuckets = (now: number) => {
    for (const [k, entry] of buckets.entries()) {
      if (entry.resetMs <= now) buckets.delete(k);
    }
    while (buckets.size >= MAX_BUCKETS) {
      const oldest = buckets.keys().next().value;
      if (oldest === undefined) break;
      buckets.delete(oldest);
    }
  };

  return (req: Request, res: Response, next: NextFunction): void => {
    const key = extractClientIp(req, trustCloudflare);
    const now = Date.now();
    if (buckets.size >= 256) {
      pruneBuckets(now);
    }
    const entry = buckets.get(key);

    if (!entry || entry.resetMs <= now) {
      buckets.set(key, { count: 1, resetMs: now + windowMs });
      next();
      return;
    }

    if (entry.count >= maxAttempts) {
      const retryAfterSec = Math.max(1, Math.ceil((entry.resetMs - now) / 1000));
      res.set("Retry-After", String(retryAfterSec)).status(429);
      if (responseFormat === "json") {
        res.json({ error: "too_many_requests", retry_after: retryAfterSec });
      } else {
        res
          .type("html")
          .send(
            renderAuthErrorPage(
              "Too many attempts",
              `Please wait ${retryAfterSec} second(s) before trying again.`,
              429
            )
          );
      }
      return;
    }

    entry.count += 1;
    next();
  };
}

export function registerOAuthRoutes(
  app: Express,
  publicUrl: string,
  store: AuthStore,
  hooks?: OAuthRouteHooks
): void {
  const protectedResourceMetadata = {
    resource: `${publicUrl}/mcp`,
    authorization_servers: [publicUrl],
    scopes_supported: ["mcp"],
    bearer_methods_supported: ["header"],
  };

  app.get("/.well-known/oauth-protected-resource", applyOAuthSecurityHeaders, (_req, res) =>
    res.json(protectedResourceMetadata)
  );
  app.get("/.well-known/oauth-protected-resource/mcp", applyOAuthSecurityHeaders, (_req, res) =>
    res.json(protectedResourceMetadata)
  );
  app.get("/.well-known/oauth-authorization-server", applyOAuthSecurityHeaders, (_req, res) => {
    res.json({
      issuer: publicUrl,
      authorization_endpoint: `${publicUrl}/authorize`,
      token_endpoint: `${publicUrl}/token`,
      registration_endpoint: `${publicUrl}/register`,
      response_types_supported: ["code"],
      grant_types_supported: ["authorization_code", "refresh_token"],
      code_challenge_methods_supported: ["S256"],
      token_endpoint_auth_methods_supported: ["none", "client_secret_post", "client_secret_basic"],
      authorization_response_iss_parameter_supported: true,
    });
  });

  const trustCloudflare = Boolean(hooks?.trustCloudflare);
  const registerLimiter = createIpRateLimiter(10, 60_000, "json", trustCloudflare);

  app.post("/register", applyOAuthSecurityHeaders, registerLimiter, (req: Request, res: Response) => {
    const rawUris: unknown = req.body?.redirect_uris;
    const redirect_uris = Array.isArray(rawUris) ? rawUris.filter(isValidRedirectUri) : [];
    if (!redirect_uris.length) {
      res.status(400).json({ error: "invalid_client_metadata" });
      return;
    }
    const rawName = asString(req.body?.client_name)?.trim();
    const client_name = rawName ? rawName.slice(0, 80) : undefined;
    const client_id = store.registerClient({ redirect_uris, ...(client_name ? { client_name } : {}) });
    if (!client_id) {
      res.status(429).json({ error: "too_many_clients" });
      return;
    }
    res.status(201).json({
      client_id,
      redirect_uris,
      ...(client_name ? { client_name } : {}),
      grant_types: ["authorization_code", "refresh_token"],
      response_types: ["code"],
      token_endpoint_auth_method: "none",
    });
  });

  app.get("/authorize", applyOAuthSecurityHeaders, (req: Request, res: Response) => {
    const client_id = asString(req.query.client_id);
    const redirect_uri = asString(req.query.redirect_uri);
    const state = asString(req.query.state) ?? "";
    const code_challenge = asString(req.query.code_challenge);
    const code_challenge_method = asString(req.query.code_challenge_method);

    if (!client_id || !isValidRedirectUri(redirect_uri) || !code_challenge || code_challenge_method !== "S256") {
      res
        .status(400)
        .type("html")
        .send(renderAuthErrorPage("Invalid request", "Missing or invalid OAuth 2.1 / PKCE (S256) parameters.", 400));
      return;
    }
    if (!store.isRegisteredClientRedirect(client_id, redirect_uri)) {
      res
        .status(400)
        .type("html")
        .send(renderAuthErrorPage("Unrecognized client", "Unknown client_id or unregistered redirect_uri.", 400));
      return;
    }
    if (!store.hasActivePairingCode() || !store.bootPairingCode) {
      res
        .status(403)
        .type("html")
        .send(
          renderAuthErrorPage(
            "No active pairing code",
            "Restart the server or press 'p' in the running terminal to mint a new one.",
            403
          )
        );
      return;
    }

    const client = store.clients.get(client_id);
    const redirectHost = new URL(redirect_uri).host;
    const csrfToken = store.issueCsrfToken({ client_id, redirect_uri, code_challenge });
    res.type("html").send(
      renderAuthorizePage({
        clientId: client_id,
        redirectUri: redirect_uri,
        state,
        codeChallenge: code_challenge,
        hostname: redirectHost,
        clientName: client?.client_name,
        csrfToken,
      })
    );
    hooks?.onAuthorizePage?.({
      pairingCode: store.bootPairingCode,
      clientId: client_id,
      ...(client?.client_name ? { clientName: client.client_name } : {}),
      hostname: redirectHost,
    });
  });

  const authorizeLimiter = createAuthorizeRateLimiter(10, 60_000, trustCloudflare);

  app.post("/authorize", applyOAuthSecurityHeaders, authorizeLimiter, (req: Request, res: Response) => {
    const client_id = asString(req.body?.client_id);
    const redirect_uri = asString(req.body?.redirect_uri);
    const state = asString(req.body?.state);
    const code_challenge = asString(req.body?.code_challenge);
    const csrf_token = asString(req.body?.csrf_token);
    const pairing_code = asString(req.body?.pairing_code) ?? "";

    if (!client_id || !isValidRedirectUri(redirect_uri) || !code_challenge) {
      res
        .status(400)
        .type("html")
        .send(renderAuthErrorPage("Invalid request", "Invalid OAuth parameters.", 400));
      return;
    }
    if (!store.isRegisteredClientRedirect(client_id, redirect_uri)) {
      res
        .status(400)
        .type("html")
        .send(renderAuthErrorPage("Unrecognized client", "Unknown client_id or unregistered redirect_uri.", 400));
      return;
    }
    if (!store.validateCsrfToken(csrf_token, { client_id, redirect_uri, code_challenge })) {
      res
        .status(403)
        .type("html")
        .send(
          renderAuthErrorPage(
            "Invalid or expired form session",
            "Reload the authorization page and try again.",
            403
          )
        );
      return;
    }
    const result = store.consumePairingCode(pairing_code);
    if (result.ok || result.locked || result.expired) {
      store.deleteCsrfToken(csrf_token);
    }
    if (!result.ok) {
      if (result.expired) {
        res
          .status(403)
          .type("html")
          .send(
            renderAuthErrorPage(
              "Pairing code expired",
              "The one-time pairing code has expired. Press 'p' in the running terminal to mint a new one.",
              403
            )
          );
        return;
      }
      if (result.locked) {
        console.warn("Pairing code locked after too many failed attempts.");
        res
          .status(403)
          .type("html")
          .send(
            renderAuthErrorPage(
              "Pairing code locked",
              "Too many failed attempts. Restart the server or press 'p' to mint a new code.",
              403
            )
          );
        return;
      }
      res
        .status(403)
        .type("html")
        .send(renderAuthErrorPage("Invalid pairing code", "The pairing code is invalid or has already been used.", 403));
      return;
    }

    store.pruneExpiredAuthCodes();
    const code = crypto.randomBytes(24).toString("base64url");
    store.authCodes.set(code, { client_id, redirect_uri, code_challenge, expMs: Date.now() + 120_000 });

    const redirect = new URL(redirect_uri);
    redirect.searchParams.set("code", code);
    redirect.searchParams.set("iss", publicUrl);
    if (state) redirect.searchParams.set("state", state);
    res.redirect(302, redirect.toString());
  });

  const tokenLimiter = createIpRateLimiter(30, 60_000, "json", trustCloudflare);

  app.post("/token", applyOAuthSecurityHeaders, tokenLimiter, (req: Request, res: Response) => {
    const grant_type = asString(req.body?.grant_type);
    const client_id = extractTokenClientId(req);
    const code = asString(req.body?.code);
    const code_verifier = asString(req.body?.code_verifier);
    const redirect_uri = asString(req.body?.redirect_uri);
    const refresh_token = asString(req.body?.refresh_token);

    if (grant_type === "authorization_code") {
      store.pruneExpiredAuthCodes();
      const entry = code ? store.authCodes.get(code) : undefined;
      if (code) store.authCodes.delete(code);
      if (
        !entry ||
        entry.expMs < Date.now() ||
        !client_id ||
        client_id !== entry.client_id ||
        entry.redirect_uri !== redirect_uri ||
        !code_verifier ||
        !safeEqual(sha256Base64Url(code_verifier), entry.code_challenge)
      ) {
        res.status(400).json({ error: "invalid_grant" });
        return;
      }
      res.json(store.issueSessionTokens(entry.client_id));
      return;
    }

    if (grant_type === "refresh_token") {
      const session = refresh_token ? store.findSessionByRefreshToken(refresh_token) : undefined;
      if (
        !session ||
        (client_id && client_id !== session.client_id) ||
        (session.refreshExpMs !== undefined && session.refreshExpMs <= Date.now())
      ) {
        if (session && session.refreshExpMs !== undefined && session.refreshExpMs <= Date.now()) {
          store.sessions.delete(session.id);
          store.save();
        }
        res.status(400).json({ error: "invalid_grant" });
        return;
      }
      res.json(store.issueSessionTokens(session.client_id, session.id));
      return;
    }

    res.status(400).json({ error: "unsupported_grant_type" });
  });
}

export function createBearerAuthMiddleware(publicUrl: string, store: AuthStore) {
  return (req: Request, res: Response, next: NextFunction): void => {
    const auth = req.headers.authorization ?? "";
    const token = auth.startsWith("Bearer ") ? auth.slice(7).trim() : "";
    const session = token ? store.findSessionByAccessToken(token) : undefined;

    if (!session || session.expMs <= Date.now()) {
      res
        .status(401)
        .set(
          "WWW-Authenticate",
          `Bearer resource_metadata="${publicUrl}/.well-known/oauth-protected-resource/mcp", scope="mcp"`
        )
        .json({ error: "unauthorized" });
      return;
    }
    session.lastUsedAt = new Date().toISOString();
    next();
  };
}

export interface OAuthRouteHooks {
  trustCloudflare?: boolean;
  onAuthorizePage?: (info: {
    pairingCode: string;
    clientId: string;
    clientName?: string;
    hostname: string;
  }) => void;
}
