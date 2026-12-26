import crypto from "node:crypto";
import fsSync from "node:fs";
import type { Express, NextFunction, Request, Response } from "express";
import { renderAuthErrorPage, renderAuthorizePage } from "./auth-page.ts";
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

export function isValidRedirectUri(uri: unknown): uri is string {
  if (typeof uri !== "string") return false;
  try {
    return new URL(uri).protocol === "https:";
  } catch {
    return false;
  }
}

export class AuthStore {
  static readonly MAX_PAIRING_FAILURES = 5;

  public bootPairingCode: string | null = null;
  private pairingFailures = 0;
  public readonly clients = new Map<string, RegisteredClient>();
  public readonly authCodes = new Map<string, AuthCodeEntry>();
  public readonly sessions = new Map<string, SessionToken>();

  constructor(private readonly storePath = TOKEN_STORE_PATH) {}

  load(): void {
    if (!fsSync.existsSync(this.storePath)) return;
    try {
      const raw = JSON.parse(fsSync.readFileSync(this.storePath, "utf8")) as PersistedAuthState;
      for (const [k, v] of Object.entries(raw.clients ?? {})) this.clients.set(k, v);
      for (const s of raw.sessions ?? []) this.sessions.set(s.id, s);
    } catch (err) {
      console.warn("Warning: could not parse .mcp-tokens.json, starting fresh.", err);
    }
  }

  save(): void {
    const data: PersistedAuthState = {
      clients: Object.fromEntries(this.clients.entries()),
      sessions: [...this.sessions.values()],
    };
    fsSync.writeFileSync(this.storePath, JSON.stringify(data, null, 2), { mode: 0o600 });
  }

  mintPairingCode(): string {
    this.pairingFailures = 0;
    this.bootPairingCode = crypto.randomBytes(18).toString("base64url");
    return this.bootPairingCode;
  }

  consumePairingCode(candidate: string): { ok: boolean; locked?: boolean } {
    if (!this.bootPairingCode) return { ok: false };
    if (safeEqual(candidate, this.bootPairingCode)) {
      this.bootPairingCode = null;
      this.pairingFailures = 0;
      return { ok: true };
    }
    this.pairingFailures += 1;
    if (this.pairingFailures >= AuthStore.MAX_PAIRING_FAILURES) {
      this.bootPairingCode = null;
      return { ok: false, locked: true };
    }
    return { ok: false };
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

  findSessionByAccessToken(token: string): SessionToken | undefined {
    for (const s of this.sessions.values()) {
      if (safeEqual(s.access_token, token)) return s;
    }
    return undefined;
  }

  findSessionByRefreshToken(token: string): SessionToken | undefined {
    for (const s of this.sessions.values()) {
      if (safeEqual(s.refresh_token, token)) return s;
    }
    return undefined;
  }

  issueSessionTokens(client_id: string, existingSessionId?: string) {
    const access_token = crypto.randomBytes(32).toString("base64url");
    const refresh_token = crypto.randomBytes(32).toString("base64url");
    const expires_in = 3600;
    const now = new Date().toISOString();
    const id = existingSessionId ?? `sess_${crypto.randomBytes(4).toString("hex")}`;
    const prev = existingSessionId ? this.sessions.get(existingSessionId) : undefined;

    this.sessions.set(id, {
      id,
      client_id,
      access_token,
      refresh_token,
      expMs: Date.now() + expires_in * 1000,
      createdAt: prev?.createdAt ?? now,
      lastUsedAt: now,
    });
    this.save();
    return { access_token, refresh_token, token_type: "Bearer", expires_in };
  }
}

export function createAuthorizeRateLimiter(maxAttempts = 10, windowMs = 60_000) {
  const buckets = new Map<string, { count: number; resetMs: number }>();

  return (req: Request, res: Response, next: NextFunction): void => {
    const forwarded = asString(req.headers["x-forwarded-for"]);
    const key = forwarded ? forwarded.split(",")[0]!.trim() : req.ip || req.socket.remoteAddress || "unknown";
    const now = Date.now();
    const entry = buckets.get(key);

    if (!entry || entry.resetMs <= now) {
      buckets.set(key, { count: 1, resetMs: now + windowMs });
      next();
      return;
    }

    if (entry.count >= maxAttempts) {
      const retryAfterSec = Math.max(1, Math.ceil((entry.resetMs - now) / 1000));
      res
        .set("Retry-After", String(retryAfterSec))
        .status(429)
        .type("html")
        .send(
          renderAuthErrorPage(
            "Too many attempts",
            `Please wait ${retryAfterSec} second(s) before trying again.`,
            429
          )
        );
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

  app.get("/.well-known/oauth-protected-resource", (_req, res) => res.json(protectedResourceMetadata));
  app.get("/.well-known/oauth-protected-resource/mcp", (_req, res) => res.json(protectedResourceMetadata));
  app.get("/.well-known/oauth-authorization-server", (_req, res) => {
    res.json({
      issuer: publicUrl,
      authorization_endpoint: `${publicUrl}/authorize`,
      token_endpoint: `${publicUrl}/token`,
      registration_endpoint: `${publicUrl}/register`,
      response_types_supported: ["code"],
      grant_types_supported: ["authorization_code", "refresh_token"],
      code_challenge_methods_supported: ["S256"],
      token_endpoint_auth_methods_supported: ["none", "client_secret_post"],
      authorization_response_iss_parameter_supported: true,
    });
  });

  app.post("/register", (req: Request, res: Response) => {
    const rawUris: unknown = req.body?.redirect_uris;
    const redirect_uris = Array.isArray(rawUris) ? rawUris.filter(isValidRedirectUri) : [];
    if (!redirect_uris.length) {
      res.status(400).json({ error: "invalid_client_metadata" });
      return;
    }
    const rawName = asString(req.body?.client_name)?.trim();
    const client_name = rawName ? rawName.slice(0, 80) : undefined;
    const client_id = `mcp_${crypto.randomBytes(12).toString("hex")}`;
    store.clients.set(client_id, { redirect_uris, ...(client_name ? { client_name } : {}) });
    store.save();
    res.status(201).json({
      client_id,
      redirect_uris,
      ...(client_name ? { client_name } : {}),
      grant_types: ["authorization_code", "refresh_token"],
      response_types: ["code"],
      token_endpoint_auth_method: "none",
    });
  });

  app.get("/authorize", (req: Request, res: Response) => {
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
    if (!store.bootPairingCode) {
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
    res.type("html").send(
      renderAuthorizePage({
        clientId: client_id,
        redirectUri: redirect_uri,
        state,
        codeChallenge: code_challenge,
        hostname: new URL(redirect_uri).hostname,
        clientName: client?.client_name,
      })
    );
    hooks?.onAuthorizePage?.({
      pairingCode: store.bootPairingCode,
      clientId: client_id,
      ...(client?.client_name ? { clientName: client.client_name } : {}),
      hostname: new URL(redirect_uri).hostname,
    });
  });

  const authorizeLimiter = createAuthorizeRateLimiter();

  app.post("/authorize", authorizeLimiter, (req: Request, res: Response) => {
    const client_id = asString(req.body?.client_id);
    const redirect_uri = asString(req.body?.redirect_uri);
    const state = asString(req.body?.state);
    const code_challenge = asString(req.body?.code_challenge);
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
    const result = store.consumePairingCode(pairing_code);
    if (!result.ok) {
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

  app.post("/token", (req: Request, res: Response) => {
    const grant_type = asString(req.body?.grant_type);
    const client_id = asString(req.body?.client_id);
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
        (client_id && client_id !== entry.client_id) ||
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
      if (!session || (client_id && client_id !== session.client_id)) {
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
  onAuthorizePage?: (info: {
    pairingCode: string;
    clientId: string;
    clientName?: string;
    hostname: string;
  }) => void;
}
