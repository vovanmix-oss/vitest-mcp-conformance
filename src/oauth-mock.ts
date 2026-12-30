import { createHash, randomBytes } from 'node:crypto';
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';

export interface MockOAuth21Server {
  issuerUrl: string;
  registerEndpoint: string;
  authorizeEndpoint: string;
  tokenEndpoint: string;
  verifyBearerHeader(authHeader: string | undefined): boolean;
  issueCodeWithPkce(input: {
    clientId: string;
    redirectUri: string;
    codeChallenge: string;
    scope?: string;
  }): string;
  close(): Promise<void>;
}

interface RegisteredClient {
  clientId: string;
  redirectUris: string[];
}

interface AuthCodeRecord {
  clientId: string;
  redirectUri: string;
  codeChallenge: string;
  scope: string;
}

/**
 * Starts a local loopback (`127.0.0.1:0`) OAuth 2.1 mock authorization server supporting:
 * - RFC 8414 `/.well-known/oauth-authorization-server`
 * - RFC 9728 `/.well-known/oauth-protected-resource`
 * - RFC 7591 Dynamic Client Registration (`POST /register`)
 * - OAuth 2.1 Authorization Code + mandatory PKCE `S256` (`GET /authorize`, `POST /token`)
 */
export async function startMockOAuth21Server(): Promise<MockOAuth21Server> {
  const clients = new Map<string, RegisteredClient>();
  const authCodes = new Map<string, AuthCodeRecord>();
  const validTokens = new Set<string>();
  let issuerUrl = '';

  const issueCode = (input: {
    clientId: string;
    redirectUri: string;
    codeChallenge: string;
    scope?: string;
  }): string => {
    const code = 'code_' + randomBytes(12).toString('hex');
    authCodes.set(code, {
      clientId: input.clientId,
      redirectUri: input.redirectUri,
      codeChallenge: input.codeChallenge,
      scope: input.scope ?? 'mcp:tools',
    });
    return code;
  };

  const server = createServer(async (req: IncomingMessage, res: ServerResponse) => {
    const url = new URL(req.url ?? '/', issuerUrl || 'http://127.0.0.1');

    if (req.method === 'GET' && url.pathname === '/.well-known/oauth-authorization-server') {
      return sendJson(res, 200, {
        issuer: issuerUrl,
        authorization_endpoint: `${issuerUrl}/authorize`,
        token_endpoint: `${issuerUrl}/token`,
        registration_endpoint: `${issuerUrl}/register`,
        response_types_supported: ['code'],
        grant_types_supported: ['authorization_code'],
        code_challenge_methods_supported: ['S256'],
        token_endpoint_auth_methods_supported: ['none'],
      });
    }

    if (req.method === 'GET' && url.pathname === '/.well-known/oauth-protected-resource') {
      return sendJson(res, 200, {
        resource: issuerUrl,
        authorization_servers: [issuerUrl],
        bearer_methods_supported: ['header'],
      });
    }

    if (req.method === 'POST' && url.pathname === '/register') {
      const body = JSON.parse(await readBody(req)) as Record<string, unknown>;
      const redirectUris = Array.isArray(body['redirect_uris'])
        ? body['redirect_uris'].filter((u): u is string => typeof u === 'string')
        : [];
      if (redirectUris.length === 0) {
        return sendJson(res, 400, { error: 'invalid_redirect_uri' });
      }
      const clientId = 'mcp_client_' + randomBytes(8).toString('hex');
      clients.set(clientId, { clientId, redirectUris });
      return sendJson(res, 201, {
        client_id: clientId,
        redirect_uris: redirectUris,
        token_endpoint_auth_method: 'none',
        grant_types: ['authorization_code'],
        response_types: ['code'],
      });
    }

    if (req.method === 'GET' && url.pathname === '/authorize') {
      const clientId = url.searchParams.get('client_id') ?? '';
      const redirectUri = url.searchParams.get('redirect_uri') ?? '';
      const challenge = url.searchParams.get('code_challenge') ?? '';
      const method = url.searchParams.get('code_challenge_method') ?? '';
      const state = url.searchParams.get('state') ?? '';

      const client = clients.get(clientId);
      if (!client || !client.redirectUris.includes(redirectUri) || method !== 'S256' || !challenge) {
        return sendJson(res, 400, { error: 'invalid_request', error_description: 'OAuth 2.1 requires registered client and PKCE S256' });
      }

      const code = issueCode({ clientId, redirectUri, codeChallenge: challenge });
      const redirectTarget = new URL(redirectUri);
      redirectTarget.searchParams.set('code', code);
      if (state) redirectTarget.searchParams.set('state', state);
      res.writeHead(302, { location: redirectTarget.toString() });
      res.end();
      return;
    }

    if (req.method === 'POST' && url.pathname === '/token') {
      const raw = await readBody(req);
      const params = raw.trim().startsWith('{')
        ? new URLSearchParams(JSON.parse(raw) as Record<string, string>)
        : new URLSearchParams(raw);

      if (params.get('grant_type') !== 'authorization_code') {
        return sendJson(res, 400, { error: 'unsupported_grant_type' });
      }
      const code = params.get('code') ?? '';
      const verifier = params.get('code_verifier') ?? '';
      const clientId = params.get('client_id') ?? '';
      const redirectUri = params.get('redirect_uri') ?? '';

      const record = authCodes.get(code);
      authCodes.delete(code); // single-use authorization code
      if (!record || record.clientId !== clientId || record.redirectUri !== redirectUri || !verifier) {
        return sendJson(res, 400, { error: 'invalid_grant' });
      }

      const computedChallenge = computePkceS256Challenge(verifier);
      if (computedChallenge !== record.codeChallenge) {
        return sendJson(res, 400, { error: 'invalid_grant', error_description: 'PKCE S256 verification failed' });
      }

      const accessToken = 'mcp_at_' + randomBytes(16).toString('hex');
      validTokens.add(accessToken);
      return sendJson(res, 200, {
        access_token: accessToken,
        token_type: 'Bearer',
        expires_in: 3600,
        scope: record.scope,
      });
    }

    sendJson(res, 404, { error: 'not_found' });
  });

  await new Promise<void>((resolve) => {
    server.listen(0, '127.0.0.1', () => resolve());
  });

  const addr = server.address() as AddressInfo;
  issuerUrl = `http://127.0.0.1:${addr.port}`;

  return {
    issuerUrl,
    registerEndpoint: `${issuerUrl}/register`,
    authorizeEndpoint: `${issuerUrl}/authorize`,
    tokenEndpoint: `${issuerUrl}/token`,
    verifyBearerHeader(authHeader) {
      if (!authHeader) return false;
      const m = /^Bearer\s+(\S+)$/i.exec(authHeader.trim());
      return Boolean(m && validTokens.has(m[1]!));
    },
    issueCodeWithPkce: issueCode,
    async close() {
      await new Promise<void>((resolve, reject) => {
        server.close((err) => (err ? reject(err) : resolve()));
      });
    },
  };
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
    req.on('data', (c: Buffer) => chunks.push(c));
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}
