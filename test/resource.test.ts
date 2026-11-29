import { describe, expect, it, vi } from "vitest";
import { createProtectedResource, protectedResourceMetadataUrl } from "../src/server";
import { base64UrlEncode } from "../src/util";

const b64json = (o: unknown) => base64UrlEncode(new TextEncoder().encode(JSON.stringify(o)));
const RESOURCE = "https://mcp.acme.test/mcp";

async function setup() {
  const issuer = `https://acme.9in.test/r${Math.random().toString(36).slice(2)}`;
  const pair = (await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"])) as CryptoKeyPair;
  const jwk = { ...(await crypto.subtle.exportKey("jwk", pair.publicKey)), kid: "k1", alg: "ES256", use: "sig" };
  const fetcher = vi.fn(async (input: RequestInfo | URL) => {
    const url = new URL(String(input instanceof Request ? input.url : input));
    if (url.pathname.endsWith("/.well-known/openid-configuration")) return Response.json({ issuer, jwks_uri: `${issuer}/.well-known/jwks.json` });
    if (url.pathname.endsWith("/.well-known/jwks.json")) return Response.json({ keys: [jwk] });
    return new Response("not found", { status: 404 });
  }) as unknown as typeof fetch;
  const now = Math.floor(Date.now() / 1000);
  const claims = (extra: Record<string, unknown> = {}) => ({ iss: issuer, sub: "usr_1", aud: RESOURCE, client_id: "dcr_abc", scope: "openid files:read", iat: now, exp: now + 300, ...extra });
  const sign = async (payload: Record<string, unknown>) => {
    const input = `${b64json({ alg: "ES256", typ: "at+jwt", kid: "k1" })}.${b64json(payload)}`;
    const sig = new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, pair.privateKey, new TextEncoder().encode(input)));
    return `${input}.${base64UrlEncode(sig)}`;
  };
  const mcp = createProtectedResource({ resource: RESOURCE, issuer, scopes: ["files:read", "files:write", "offline_access"], resourceName: "Acme Files", fetch: fetcher });
  return { issuer, mcp, sign, claims, fetcher };
}

const withToken = (token: string) => new Request(RESOURCE, { method: "POST", headers: { Authorization: `Bearer ${token}` } });

describe("protected resource metadata (RFC 9728)", () => {
  it("builds the well-known URL by inserting the suffix before the path", () => {
    expect(protectedResourceMetadataUrl("https://mcp.acme.test/mcp")).toBe("https://mcp.acme.test/.well-known/oauth-protected-resource/mcp");
    expect(protectedResourceMetadataUrl("https://mcp.acme.test/")).toBe("https://mcp.acme.test/.well-known/oauth-protected-resource");
    expect(protectedResourceMetadataUrl("https://mcp.acme.test")).toBe("https://mcp.acme.test/.well-known/oauth-protected-resource");
    expect(protectedResourceMetadataUrl("https://mcp.acme.test:8443/a/b/")).toBe("https://mcp.acme.test:8443/.well-known/oauth-protected-resource/a/b");
  });

  it("serves the document at the path form and the root, with CORS, and nothing else", async () => {
    const { mcp, issuer } = await setup();
    expect(mcp.metadataPath).toBe("/.well-known/oauth-protected-resource/mcp");
    const res = mcp.handleMetadata(new Request("https://mcp.acme.test/.well-known/oauth-protected-resource/mcp"))!;
    expect(res.status).toBe(200);
    expect(res.headers.get("access-control-allow-origin")).toBe("*");
    expect(await res.json()).toEqual({
      resource: RESOURCE,
      authorization_servers: [issuer],
      scopes_supported: ["files:read", "files:write"],
      bearer_methods_supported: ["header"],
      resource_name: "Acme Files",
    });
    expect(mcp.handleMetadata(new Request("https://mcp.acme.test/.well-known/oauth-protected-resource"))?.status).toBe(200);
    expect(mcp.handleMetadata(new Request("https://mcp.acme.test/.well-known/oauth-protected-resource/mcp", { method: "OPTIONS" }))?.status).toBe(204);
    expect(mcp.handleMetadata(new Request("https://mcp.acme.test/mcp"))).toBeNull();
    expect(mcp.handleMetadata(new Request("https://mcp.acme.test/.well-known/oauth-protected-resource/mcp", { method: "POST" }))).toBeNull();
    const single = createProtectedResource({ resource: RESOURCE, issuer, rootMetadata: false });
    expect(single.handleMetadata(new Request("https://mcp.acme.test/.well-known/oauth-protected-resource"))).toBeNull();
  });

  it("refuses resources that aren't https URLs without a fragment", () => {
    expect(() => createProtectedResource({ resource: "mcp.acme.test", issuer: "https://acme.9in.test" })).toThrow(/absolute URL/);
    expect(() => createProtectedResource({ resource: "https://mcp.acme.test/#x", issuer: "https://acme.9in.test" })).toThrow(/fragment/);
    expect(() => createProtectedResource({ resource: "http://mcp.acme.test/mcp", issuer: "https://acme.9in.test" })).toThrow(/https/);
    expect(() => createProtectedResource({ resource: "http://localhost:3000/mcp", issuer: "https://acme.9in.test" })).not.toThrow();
  });
});

describe("bearer token checks", () => {
  it("challenges a request without a token with the metadata URL and scopes (401, no error code)", async () => {
    const { mcp } = await setup();
    const auth = await mcp.authenticate(new Request(RESOURCE));
    expect(auth.ok).toBe(false);
    if (auth.ok) return;
    expect(auth.status).toBe(401);
    expect(auth.error).toBeNull();
    expect(auth.wwwAuthenticate).toBe('Bearer resource_metadata="https://mcp.acme.test/.well-known/oauth-protected-resource/mcp", scope="files:read files:write"');
    expect(auth.response.status).toBe(401);
    expect(auth.response.headers.get("www-authenticate")).toBe(auth.wwwAuthenticate);
    // The scopes a call needs replace the configured ones in the challenge.
    const scoped = await mcp.authenticate(new Request(RESOURCE), { scope: "files:write" });
    expect(!scoped.ok && scoped.wwwAuthenticate).toContain('scope="files:write"');
    // Basic credentials are no bearer token.
    const basic = await mcp.authenticate(new Request(RESOURCE, { headers: { Authorization: "Basic abc" } }));
    expect(!basic.ok && basic.status).toBe(401);
    const malformed = await mcp.authenticate(new Request(RESOURCE, { headers: { Authorization: "Bearer a b" } }));
    expect(!malformed.ok && [malformed.status, malformed.error]).toEqual([400, "invalid_request"]);
  });

  it("accepts a token for this resource and refuses other audiences, expired tokens and missing scopes", async () => {
    const { mcp, sign, claims } = await setup();
    const ok = await mcp.authenticate(withToken(await sign(claims())), { scope: "files:read" });
    expect(ok.ok && ok.claims).toMatchObject({ sub: "usr_1", client_id: "dcr_abc" });

    const other = await mcp.authenticate(withToken(await sign(claims({ aud: "https://other.acme.test/mcp" }))));
    expect(!other.ok && [other.status, other.error]).toEqual([401, "invalid_token"]);
    expect(!other.ok && other.wwwAuthenticate).toMatch(/error="invalid_token", error_description="audience mismatch"/);

    const expired = await mcp.authenticate(withToken(await sign(claims({ exp: Math.floor(Date.now() / 1000) - 600 }))));
    expect(!expired.ok && expired.status).toBe(401);

    const scope = await mcp.authenticate(withToken(await sign(claims())), { scope: ["files:read", "files:write"] });
    expect(!scope.ok && [scope.status, scope.error]).toEqual([403, "insufficient_scope"]);
    expect(!scope.ok && scope.wwwAuthenticate).toContain('scope="files:read files:write"');
    expect(!scope.ok && scope.wwwAuthenticate).toContain('resource_metadata="https://mcp.acme.test/.well-known/oauth-protected-resource/mcp"');
    expect(!scope.ok && (await scope.response.json())).toEqual({ error: "insufficient_scope", error_description: "missing files:write" });
  });

  it("compares the audience without a trailing slash, and reads Node-style headers", async () => {
    const { issuer, mcp, sign, claims, fetcher } = await setup();
    // Configured with a trailing slash: a token for the slash-less identifier is for it too.
    const slashed = createProtectedResource({ resource: `${RESOURCE}/`, issuer, fetch: fetcher });
    expect((await slashed.authenticate(withToken(await sign(claims())))).ok).toBe(true);
    // Node's IncomingMessage.headers (lowercase names) work as well as a Request.
    expect((await mcp.authenticate({ headers: { authorization: `Bearer ${await sign(claims())}` } })).ok).toBe(true);
    expect((await mcp.authenticate({ headers: {} })).ok).toBe(false);
  });

  it("escapes quotes in challenge values", async () => {
    const { mcp } = await setup();
    expect(mcp.challenge({ error: "invalid_token", description: 'bad "token"' })).toContain('error_description="bad \\"token\\""');
  });
});
