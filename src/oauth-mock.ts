import { createHash, randomBytes } from 'node:crypto';
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';

export interface MockOAuth21ServerOptions {
  tokenTtlMs?: number;
  codeTtlMs?: number;
}

export interface MockOAuth21Server {
  issuerUrl: string;
  protectedResourceMetadataUrl: string;
  wwwAuthenticateHeader: string;
  registerEndpoint: string;
  authorizeEndpoint: string;
  tokenEndpoint: string;
  revocationEndpoint: string;
  verifyBearerHeader(authHeader: string | undefined, expectedResource?: string): boolean;
  revokeToken(token: string): boolean;
  issueCodeWithPkce(input: {
    clientId: string;
    redirectUri: string;
    codeChallenge: string;
    scope?: string;
    resource?: string;
  }): string;
  close(): Promise<void>;
}

interface RegisteredClient {
  clientId: string;
  redirectUris: string[];
  applicationType?: string;
}

interface AuthCodeRecord {
  clientId: string;
  redirectUri: string;
  codeChallenge: string;
  scope: string;
  expiresAt: number;
  resource?: string;
}

interface AccessTokenRecord {
  grantId: string;
  clientId: string;
  scope: string;
  expiresAt: number;
  resource?: string;
}

interface RefreshTokenRecord {
  grantId: string;
  clientId: string;
  scope: string;
  expiresAt: number;
  resource?: string;
}

const LOOPBACK_REDIRECT_HOSTS = new Set(['127.0.0.1', 'localhost', '[::1]', '::1']);
const FORBIDDEN_REDIRECT_SCHEMES = new Set([
  'javascript:',
  'data:',
  'vbscript:',
  'file:',
  'blob:',
  'about:',
  'mailto:',
  'tel:',
  'ws:',
  'wss:',
  'ftp:',
]);

function parseFormOrJsonParams(raw: string): URLSearchParams | null {
  if (raw.trim().startsWith('{')) {
    let parsedJson: unknown;
    try {
      parsedJson = JSON.parse(raw);
    } catch {
      return null;
    }
    if (typeof parsedJson !== 'object' || parsedJson === null || Array.isArray(parsedJson)) {
      return null;
    }
    const params = new URLSearchParams();
    for (const [k, v] of Object.entries(parsedJson as Record<string, unknown>)) {
      if (typeof v === 'string') params.set(k, v);
    }
    return params;
  }
  return new URLSearchParams(raw);
}

export async function startMockOAuth21Server(options: MockOAuth21ServerOptions = {}): Promise<MockOAuth21Server> {
  const tokenTtlMs = options.tokenTtlMs ?? 3_600_000;
  const codeTtlMs = options.codeTtlMs ?? 300_000;
  const clients = new Map<string, RegisteredClient>();
  const authCodes = new Map<string, AuthCodeRecord>();
  const validTokens = new Map<string, AccessTokenRecord>();
  const refreshTokens = new Map<string, RefreshTokenRecord>();
  const rotatedRefreshGrants = new Map<string, { grantId: string; clientId: string }>();
  let issuerUrl = '';

  const revokeGrantFamily = (grantId: string): void => {
    for (const [atKey, atRec] of validTokens) {
      if (atRec.grantId === grantId) {
        validTokens.delete(atKey);
      }
    }
    for (const [rtKey, rtRec] of refreshTokens) {
      if (rtRec.grantId === grantId) {
        refreshTokens.delete(rtKey);
      }
    }
  };

  const revokeTokenInternal = (token: string): boolean => {
    const rt = refreshTokens.get(token);
    if (rt) {
      revokeGrantFamily(rt.grantId);
      return true;
    }
    const rotated = rotatedRefreshGrants.get(token);
    if (rotated) {
      revokeGrantFamily(rotated.grantId);
      rotatedRefreshGrants.delete(token);
      return true;
    }
    const at = validTokens.get(token);
    if (at) {
      validTokens.delete(token);
      return true;
    }
    return false;
  };

  const issueCode = (input: {
    clientId: string;
    redirectUri: string;
    codeChallenge: string;
    scope?: string;
    resource?: string;
  }): string => {
    const code = 'code_' + randomBytes(12).toString('hex');
    authCodes.set(code, {
      clientId: input.clientId,
      redirectUri: input.redirectUri,
      codeChallenge: input.codeChallenge,
      scope: input.scope ?? 'mcp:tools',
      expiresAt: Date.now() + codeTtlMs,
      ...(input.resource ? { resource: input.resource } : {}),
    });
    return code;
  };

  const server = createServer(async (req: IncomingMessage, res: ServerResponse) => {
    try {
      const url = new URL(req.url ?? '/', issuerUrl || 'http://127.0.0.1');

      if (req.method === 'GET' && url.pathname === '/.well-known/oauth-authorization-server') {
        return sendJson(res, 200, {
          issuer: issuerUrl,
          authorization_endpoint: `${issuerUrl}/authorize`,
          token_endpoint: `${issuerUrl}/token`,
          registration_endpoint: `${issuerUrl}/register`,
          revocation_endpoint: `${issuerUrl}/revoke`,
          response_types_supported: ['code'],
          grant_types_supported: ['authorization_code', 'refresh_token'],
          code_challenge_methods_supported: ['S256'],
          token_endpoint_auth_methods_supported: ['none'],
          revocation_endpoint_auth_methods_supported: ['none'],
          authorization_response_iss_parameter_supported: true,
          client_id_metadata_document_supported: true,
        });
      }

      if (
        req.method === 'GET' &&
        (url.pathname === '/.well-known/oauth-protected-resource' ||
          url.pathname.startsWith('/.well-known/oauth-protected-resource/'))
      ) {
        const suffix = url.pathname.slice('/.well-known/oauth-protected-resource'.length);
        return sendJson(res, 200, {
          resource: suffix && suffix !== '/' ? `${issuerUrl}${suffix}` : issuerUrl,
          authorization_servers: [issuerUrl],
          bearer_methods_supported: ['header'],
        });
      }

      if (req.method === 'POST' && url.pathname === '/register') {
        let body: unknown;
        try {
          body = JSON.parse(await readBody(req));
        } catch {
          return sendJson(res, 400, {
            error: 'invalid_client_metadata',
            error_description: 'Request body must be valid JSON',
          });
        }
        if (typeof body !== 'object' || body === null || Array.isArray(body)) {
          return sendJson(res, 400, { error: 'invalid_client_metadata' });
        }
        const rec = body as Record<string, unknown>;
        const rawUris = rec['redirect_uris'];
        if (
          !Array.isArray(rawUris) ||
          rawUris.length === 0 ||
          !rawUris.every((u): u is string => typeof u === 'string' && isValidRedirectUri(u))
        ) {
          return sendJson(res, 400, { error: 'invalid_redirect_uri' });
        }
        const redirectUris = rawUris;
        const appType = typeof rec['application_type'] === 'string' ? rec['application_type'] : 'native';
        const clientId = 'mcp_client_' + randomBytes(8).toString('hex');
        clients.set(clientId, { clientId, redirectUris, applicationType: appType });
        return sendJson(res, 201, {
          client_id: clientId,
          redirect_uris: redirectUris,
          application_type: appType,
          token_endpoint_auth_method: 'none',
          grant_types: ['authorization_code', 'refresh_token'],
          response_types: ['code'],
        });
      }

      if (req.method === 'GET' && url.pathname === '/authorize') {
        const clientId = url.searchParams.get('client_id') ?? '';
        const redirectUri = url.searchParams.get('redirect_uri') ?? '';
        const challenge = url.searchParams.get('code_challenge') ?? '';
        const method = url.searchParams.get('code_challenge_method') ?? '';
        const state = url.searchParams.get('state') ?? '';
        const scope = url.searchParams.get('scope') ?? 'mcp:tools';
        const resource = url.searchParams.get('resource') ?? undefined;

        const client = clients.get(clientId);
        if (!client || !client.redirectUris.includes(redirectUri) || method !== 'S256' || !challenge) {
          return sendJson(res, 400, {
            error: 'invalid_request',
            error_description: 'OAuth 2.1 requires registered client, exact redirect_uri, and PKCE S256',
          });
        }
        if (resource !== undefined && !isValidResourceIndicator(resource)) {
          return sendJson(res, 400, {
            error: 'invalid_target',
            error_description: 'RFC 8707 resource indicator must be an absolute URI without a fragment',
          });
        }

        const code = issueCode({ clientId, redirectUri, codeChallenge: challenge, scope, resource });
        const redirectTarget = new URL(redirectUri);
        redirectTarget.searchParams.set('code', code);
        redirectTarget.searchParams.set('iss', issuerUrl);
        if (state) redirectTarget.searchParams.set('state', state);
        res.writeHead(302, { location: redirectTarget.toString() });
        res.end();
        return;
      }

      if (req.method === 'POST' && url.pathname === '/token') {
        const raw = await readBody(req);
        const params = parseFormOrJsonParams(raw);
        if (!params) {
          return sendJson(res, 400, {
            error: 'invalid_request',
            error_description: 'Malformed JSON in token request',
          });
        }

        const grantType = params.get('grant_type');
        if (grantType === 'refresh_token') {
          const rtKey = params.get('refresh_token') ?? '';
          const clientId = params.get('client_id') ?? '';
          const replayed = rotatedRefreshGrants.get(rtKey);
          if (replayed && (!clientId || replayed.clientId === clientId)) {
            // OAuth 2.1 §4.3.1: replay of an already-rotated public-client refresh token revokes the entire grant family
            revokeGrantFamily(replayed.grantId);
            rotatedRefreshGrants.delete(rtKey);
            return sendJson(res, 400, {
              error: 'invalid_grant',
              error_description: 'Rotated refresh token replay detected; grant family revoked',
            });
          }
          const rtRecord = refreshTokens.get(rtKey);
          if (!rtRecord || Date.now() >= rtRecord.expiresAt || (clientId && rtRecord.clientId !== clientId)) {
            if (rtRecord && Date.now() >= rtRecord.expiresAt) refreshTokens.delete(rtKey);
            return sendJson(res, 400, { error: 'invalid_grant', error_description: 'Refresh token invalid or revoked' });
          }
          // OAuth 2.1 rotated refresh token issuance
          refreshTokens.delete(rtKey);
          rotatedRefreshGrants.set(rtKey, { grantId: rtRecord.grantId, clientId: rtRecord.clientId });
          const nextAccessToken = 'mcp_at_' + randomBytes(16).toString('hex');
          const nextRefreshToken = 'mcp_rt_' + randomBytes(16).toString('hex');
          validTokens.set(nextAccessToken, {
            grantId: rtRecord.grantId,
            clientId: rtRecord.clientId,
            scope: rtRecord.scope,
            expiresAt: Date.now() + tokenTtlMs,
            ...(rtRecord.resource ? { resource: rtRecord.resource } : {}),
          });
          refreshTokens.set(nextRefreshToken, {
            ...rtRecord,
            expiresAt: Date.now() + tokenTtlMs * 24,
          });
          return sendJson(res, 200, {
            access_token: nextAccessToken,
            refresh_token: nextRefreshToken,
            token_type: 'Bearer',
            expires_in: Math.max(1, Math.round(tokenTtlMs / 1000)),
            scope: rtRecord.scope,
          });
        }

        if (grantType !== 'authorization_code') {
          return sendJson(res, 400, { error: 'unsupported_grant_type' });
        }
        const code = params.get('code') ?? '';
        const verifier = params.get('code_verifier') ?? '';
        const clientId = params.get('client_id') ?? '';
        const redirectUri = params.get('redirect_uri') ?? '';
        const requestedResource = params.get('resource') ?? undefined;

        const record = authCodes.get(code);
        authCodes.delete(code);
        if (
          !record ||
          Date.now() >= record.expiresAt ||
          record.clientId !== clientId ||
          record.redirectUri !== redirectUri ||
          !verifier
        ) {
          return sendJson(res, 400, { error: 'invalid_grant' });
        }
        if (requestedResource !== undefined && !isValidResourceIndicator(requestedResource)) {
          return sendJson(res, 400, {
            error: 'invalid_target',
            error_description: 'RFC 8707 resource indicator must be an absolute URI without a fragment',
          });
        }
        if (record.resource !== undefined && record.resource !== requestedResource) {
          return sendJson(res, 400, {
            error: 'invalid_target',
            error_description: 'RFC 8707 resource indicator mismatch',
          });
        }

        const computedChallenge = computePkceS256Challenge(verifier);
        if (computedChallenge !== record.codeChallenge) {
          return sendJson(res, 400, { error: 'invalid_grant', error_description: 'PKCE S256 verification failed' });
        }

        const grantId = 'grant_' + randomBytes(12).toString('hex');
        const accessToken = 'mcp_at_' + randomBytes(16).toString('hex');
        const refreshToken = 'mcp_rt_' + randomBytes(16).toString('hex');
        const boundResource = requestedResource ?? record.resource;
        validTokens.set(accessToken, {
          grantId,
          clientId,
          scope: record.scope,
          expiresAt: Date.now() + tokenTtlMs,
          ...(boundResource ? { resource: boundResource } : {}),
        });
        refreshTokens.set(refreshToken, {
          grantId,
          clientId,
          scope: record.scope,
          expiresAt: Date.now() + tokenTtlMs * 24,
          ...(boundResource ? { resource: boundResource } : {}),
        });
        return sendJson(res, 200, {
          access_token: accessToken,
          refresh_token: refreshToken,
          token_type: 'Bearer',
          expires_in: Math.max(1, Math.round(tokenTtlMs / 1000)),
          scope: record.scope,
        });
      }

      // RFC 7009 OAuth 2.0/2.1 Token Revocation endpoint
      if (req.method === 'POST' && url.pathname === '/revoke') {
        const raw = await readBody(req);
        const params = parseFormOrJsonParams(raw);
        if (!params) {
          return sendJson(res, 400, { error: 'invalid_request', error_description: 'Malformed revocation body' });
        }
        const token = (params.get('token') ?? '').trim();
        if (!token) {
          return sendJson(res, 400, { error: 'invalid_request', error_description: 'Missing required token parameter' });
        }
        revokeTokenInternal(token);
        // RFC 7009 §2.2: authorization server responds with HTTP 200 for both revoked and unknown tokens
        return sendJson(res, 200, {});
      }

      sendJson(res, 404, { error: 'not_found' });
    } catch {
      if (!res.headersSent) {
        sendJson(res, 400, { error: 'invalid_request', error_description: 'Unhandled request error' });
      } else {
        res.end();
      }
    }
  });

  await new Promise<void>((resolve) => {
    server.listen(0, '127.0.0.1', () => resolve());
  });

  const addr = server.address() as AddressInfo;
  issuerUrl = `http://127.0.0.1:${addr.port}`;
  const protectedResourceMetadataUrl = `${issuerUrl}/.well-known/oauth-protected-resource`;

  return {
    issuerUrl,
    protectedResourceMetadataUrl,
    wwwAuthenticateHeader: `Bearer resource_metadata="${protectedResourceMetadataUrl}"`,
    registerEndpoint: `${issuerUrl}/register`,
    authorizeEndpoint: `${issuerUrl}/authorize`,
    tokenEndpoint: `${issuerUrl}/token`,
    revocationEndpoint: `${issuerUrl}/revoke`,
    verifyBearerHeader(authHeader, expectedResource) {
      if (!authHeader) return false;
      const m = /^Bearer\s+(\S+)$/i.exec(authHeader.trim());
      if (!m) return false;
      const tokenKey = m[1]!;
      const tok = validTokens.get(tokenKey);
      if (!tok) return false;
      if (Date.now() >= tok.expiresAt) {
        validTokens.delete(tokenKey);
        return false;
      }
      if (expectedResource !== undefined && tok.resource !== expectedResource) {
        return false;
      }
      return true;
    },
    revokeToken: revokeTokenInternal,
    issueCodeWithPkce: issueCode,
    async close() {
      await new Promise<void>((resolve, reject) => {
        server.close((err) => (err ? reject(err) : resolve()));
      });
    },
  };
}

export function isValidRedirectUri(uri: string): boolean {
  try {
    const parsed = new URL(uri);
    if (parsed.hash !== '') return false;
    const proto = parsed.protocol.toLowerCase();
    if (FORBIDDEN_REDIRECT_SCHEMES.has(proto)) return false;
    if (proto === 'https:') {
      return parsed.hostname.length > 0;
    }
    if (proto === 'http:') {
      return LOOPBACK_REDIRECT_HOSTS.has(parsed.hostname.toLowerCase());
    }
    if (!/^[a-z][a-z0-9+.-]*:$/.test(proto)) {
      return false;
    }
    return parsed.hostname.length > 0 || parsed.pathname.startsWith('/');
  } catch {
    return false;
  }
}

function isValidResourceIndicator(resourceUri: string): boolean {
  try {
    const parsed = new URL(resourceUri);
    if (parsed.hash !== '') return false;
    const proto = parsed.protocol.toLowerCase();
    if (FORBIDDEN_REDIRECT_SCHEMES.has(proto)) return false;
    if (proto === 'http:' || proto === 'https:') {
      return parsed.hostname.length > 0;
    }
    return /^[a-z][a-z0-9+.-]*:$/.test(proto) && (parsed.hostname.length > 0 || parsed.pathname.startsWith('/'));
  } catch {
    return false;
  }
}

export function computePkceS256Challenge(codeVerifier: string): string {
  return createHash('sha256').update(codeVerifier, 'ascii').digest('base64url');
}

function sendJson(res: ServerResponse, status: number, payload: unknown): void {
  const body = JSON.stringify(payload);
  res.writeHead(status, {
    'content-type': 'application/json',
    'cache-control': 'no-store',
  });
  res.end(body);
}

function readBody(req: IncomingMessage): Promise<string> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let total = 0;
    const MAX_BODY = 1024 * 1024;
    req.on('data', (c: Buffer) => {
      total += c.length;
      if (total > MAX_BODY) {
        reject(new Error('Payload too large'));
        req.destroy();
        return;
      }
      chunks.push(c);
    });
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}
