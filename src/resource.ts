import { NineError, normalizeIssuer } from "./util.js";
import type { AccessTokenClaims, Store, TokenVerifier, VerificationMode } from "./server.js";

/**
 * OAuth 2.0 Protected Resource Metadata (RFC 9728) and bearer-token checks for a server that
 * accepts 9in access tokens, such as an MCP server: it publishes where its authorization
 * server is, answers requests without a valid token with a `WWW-Authenticate` challenge that
 * points there, and accepts only tokens issued for its own URL (the RFC 8707 audience).
 */

/** The RFC 9728 document a protected resource publishes. */
export interface ProtectedResourceMetadata {
  resource: string;
  authorization_servers: string[];
  scopes_supported?: string[];
  bearer_methods_supported: string[];
  resource_name?: string;
  resource_documentation?: string;
}

export interface ProtectedResourceOptions {
  /**
   * This server's URL as clients use it, e.g. `https://mcp.example.com/mcp`. Define an API in
   * 9in with exactly this identifier: tokens for it carry it as their audience.
   */
  resource: string;
  /** Your tenant's issuer, e.g. `https://acme.9in.io` (or your custom domain). */
  issuer: string;
  /**
   * Scopes this server understands, listed as `scopes_supported` and asked for when a request
   * has no token. `offline_access` is left out (MCP: servers should not ask for it).
   */
  scopes?: string[];
  /** A name clients can show. */
  resourceName?: string;
  /** A page that documents this server. */
  resourceDocumentation?: string;
  /**
   * Also answer `/.well-known/oauth-protected-resource` (no path) in `handleMetadata`, for
   * clients that only try the root. Default true; turn it off when one host serves several
   * protected resources.
   */
  rootMetadata?: boolean;
  /** How tokens are checked; see `createTokenVerifier`. Default `local`. */
  mode?: VerificationMode;
  /** A confidential application's credentials, for `hybrid` and `introspect` modes. */
  clientId?: string;
  clientSecret?: string;
  cacheTtl?: number;
  store?: Store;
  /** The API's shared secret, when it signs with an HMAC key. */
  secret?: string;
  clockTolerance?: number;
  allowInsecureIssuer?: boolean;
  fetch?: typeof fetch;
}

/** Headers in any common shape: a Request, a Headers object, or Node's `IncomingMessage.headers`. */
export type HeaderSource = Request | { headers: Headers | Record<string, string | string[] | undefined> };

export type ResourceAuthResult =
  | { ok: true; claims: AccessTokenClaims; token: string }
  | {
      ok: false;
      /** 401 (no token, or not valid here), 403 (missing scope) or 400 (malformed header). */
      status: 400 | 401 | 403;
      /** `invalid_token`, `insufficient_scope`, `invalid_request`, or null when no token was sent. */
      error: string | null;
      description: string;
      /** The `WWW-Authenticate` header value to send. */
      wwwAuthenticate: string;
      /** A JSON body to send: `{ error, error_description }`. */
      body: { error: string; error_description: string };
      /** The whole answer as a Fetch API Response. */
      response: Response;
    };

export interface ProtectedResource {
  /** The resource URL, as configured. */
  readonly resource: string;
  /** Path of the metadata document on this host, e.g. `/.well-known/oauth-protected-resource/mcp`. */
  readonly metadataPath: string;
  /** Full URL of the metadata document (the `resource_metadata` in challenges). */
  readonly metadataUrl: string;
  /** The RFC 9728 document. */
  metadata(): ProtectedResourceMetadata;
  /** The metadata document as a JSON Response (cacheable, readable from browsers). */
  metadataResponse(): Response;
  /** The metadata Response when `request` asks for it (GET, HEAD or a CORS preflight), else null. */
  handleMetadata(request: Request): Response | null;
  /**
   * Checks the request's bearer token: issuer, signature, expiry, audience (this resource) and
   * `scope` when given. On failure, the status and challenge to answer with.
   */
  authenticate(request: HeaderSource, options?: { scope?: string | string[] }): Promise<ResourceAuthResult>;
  /** Verifies a token string; throws `NineError` (`invalid_token` 401, `insufficient_scope` 403). */
  verify(token: string | null | undefined, options?: { scope?: string | string[] }): Promise<AccessTokenClaims>;
  /** A `WWW-Authenticate` value pointing at this resource's metadata. */
  challenge(options?: { error?: string; description?: string; scope?: string | string[] }): string;
}

/**
 * The RFC 9728 well-known URL for a resource: `/.well-known/oauth-protected-resource` inserted
 * between the host and the path (`https://mcp.example.com/mcp` →
 * `https://mcp.example.com/.well-known/oauth-protected-resource/mcp`), the query kept.
 */
export function protectedResourceMetadataUrl(resource: string): string {
  const url = new URL(resource);
  const path = url.pathname === "/" ? "" : url.pathname.replace(/\/$/, "");
  return `${url.origin}/.well-known/oauth-protected-resource${path}${url.search}`;
}

/** The resource URL in a comparable form: lowercase scheme and host (the URL parser does it), no default port, no trailing slash. */
function canonical(resource: string): string {
  const url = new URL(resource);
  const path = url.pathname.endsWith("/") ? url.pathname.slice(0, -1) : url.pathname;
  return `${url.protocol}//${url.host}${path}${url.search}`;
}

function quote(value: string): string {
  return `"${value.replace(/[\\"]/g, (c) => `\\${c}`).replace(/[\r\n]/g, " ")}"`;
}

function scopeList(scope: string | string[] | undefined): string[] {
  if (!scope) return [];
  return (Array.isArray(scope) ? scope : scope.split(" ")).filter((s) => s && s !== "offline_access");
}

function headerValue(source: HeaderSource, name: string): string | undefined {
  const headers = source.headers;
  if (typeof (headers as Headers).get === "function") return (headers as Headers).get(name) ?? undefined;
  const value = (headers as Record<string, string | string[] | undefined>)[name.toLowerCase()];
  return Array.isArray(value) ? value[0] : value;
}

/**
 * Builds the helper around a token verifier for the resource's audience (`createProtectedResource`
 * in `@9in-io/sdk/server` passes one from `createTokenVerifier`).
 *
 * Everything a protected resource (an MCP server, or any API that 9in issues tokens for) needs:
 *
 *   const mcp = createProtectedResource({ resource: "https://mcp.example.com/mcp", issuer: "https://acme.9in.io", scopes: ["files:read"] });
 *
 *   // in your fetch handler
 *   const metadata = mcp.handleMetadata(request);
 *   if (metadata) return metadata;
 *   const auth = await mcp.authenticate(request, { scope: "files:read" });
 *   if (!auth.ok) return auth.response;
 *   // auth.claims.sub is the user, auth.claims.client_id the app acting for them
 *
 * Tokens are checked locally against your tenant's keys by default; pass `mode: "hybrid"` with a
 * confidential application's credentials when a revoked token must stop working at once.
 */
export function buildProtectedResource(options: ProtectedResourceOptions, makeVerifier: (audience: string[]) => TokenVerifier): ProtectedResource {
  if (/#/.test(options.resource)) throw new NineError("invalid_options", "resource must not have a fragment");
  let parsed: URL;
  try {
    parsed = new URL(options.resource);
  } catch {
    throw new NineError("invalid_options", "resource must be an absolute URL");
  }
  if (parsed.protocol !== "https:" && !(parsed.protocol === "http:" && /^(localhost|127\.0\.0\.1|\[::1\])$/.test(parsed.hostname))) {
    throw new NineError("invalid_options", "resource must be an https URL (http only on localhost)");
  }
  const issuer = normalizeIssuer(options.issuer, options.allowInsecureIssuer);
  const resource = options.resource;
  const metadataUrl = protectedResourceMetadataUrl(resource);
  const metadataPath = new URL(metadataUrl).pathname;
  const scopes = scopeList(options.scopes);
  const verifier = makeVerifier([...new Set([resource, canonical(resource)])]);

  const document: ProtectedResourceMetadata = {
    resource,
    authorization_servers: [issuer],
    ...(scopes.length ? { scopes_supported: scopes } : {}),
    bearer_methods_supported: ["header"],
    ...(options.resourceName ? { resource_name: options.resourceName } : {}),
    ...(options.resourceDocumentation ? { resource_documentation: options.resourceDocumentation } : {}),
  };

  function challenge(extra: { error?: string; description?: string; scope?: string | string[] } = {}): string {
    const parts = [`resource_metadata=${quote(metadataUrl)}`];
    const wanted = scopeList(extra.scope);
    const scope = wanted.length ? wanted : scopes;
    if (scope.length) parts.push(`scope=${quote(scope.join(" "))}`);
    if (extra.error) parts.push(`error=${quote(extra.error)}`);
    if (extra.description) parts.push(`error_description=${quote(extra.description)}`);
    return `Bearer ${parts.join(", ")}`;
  }

  function failure(status: 400 | 401 | 403, error: string | null, description: string, scope?: string | string[]): ResourceAuthResult {
    const wwwAuthenticate = challenge({ error: error ?? undefined, description: error ? description : undefined, scope });
    const body = { error: error ?? "unauthorized", error_description: description };
    return {
      ok: false,
      status,
      error,
      description,
      wwwAuthenticate,
      body,
      get response() {
        return new Response(JSON.stringify(body), {
          status,
          headers: { "Content-Type": "application/json", "WWW-Authenticate": wwwAuthenticate, "Cache-Control": "no-store" },
        });
      },
    };
  }

  function metadataResponse(): Response {
    return new Response(JSON.stringify(document), {
      headers: { "Content-Type": "application/json", "Cache-Control": "public, max-age=3600", "Access-Control-Allow-Origin": "*" },
    });
  }

  return {
    resource,
    metadataPath,
    metadataUrl,
    metadata: () => structuredClone(document),
    metadataResponse,
    handleMetadata(request) {
      const url = new URL(request.url);
      const root = "/.well-known/oauth-protected-resource";
      if (url.pathname !== metadataPath && !(options.rootMetadata !== false && url.pathname === root)) return null;
      if (request.method === "OPTIONS") {
        return new Response(null, {
          status: 204,
          headers: { "Access-Control-Allow-Origin": "*", "Access-Control-Allow-Methods": "GET", "Access-Control-Allow-Headers": "*", "Access-Control-Max-Age": "86400" },
        });
      }
      if (request.method !== "GET" && request.method !== "HEAD") return null;
      return metadataResponse();
    },
    async authenticate(request, extra = {}) {
      const header = headerValue(request, "authorization");
      if (!header) return failure(401, null, "this resource needs a 9in access token", extra.scope);
      const match = /^Bearer[ ]+([A-Za-z0-9\-._~+/]+=*)\s*$/i.exec(header);
      if (!match) {
        // Another scheme (Basic…) counts as no token; a Bearer header that isn't a token is malformed.
        return /^Bearer\b/i.test(header)
          ? failure(400, "invalid_request", "malformed Authorization header", extra.scope)
          : failure(401, null, "this resource needs a 9in access token", extra.scope);
      }
      const token = match[1]!;
      try {
        const claims = await verifier.verify(token, { scope: extra.scope });
        return { ok: true, claims, token };
      } catch (error) {
        if (!(error instanceof NineError) || (error.code !== "insufficient_scope" && error.code !== "invalid_token")) throw error;
        // NineError messages are "code: description".
        const description = error.message.startsWith(`${error.code}: `) ? error.message.slice(error.code.length + 2) : error.message;
        return error.code === "insufficient_scope" ? failure(403, "insufficient_scope", description, extra.scope) : failure(401, "invalid_token", description, extra.scope);
      }
    },
    verify: (token, extra = {}) => verifier.verify(token, extra),
    challenge,
  };
}
