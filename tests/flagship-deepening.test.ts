import { randomBytes } from 'node:crypto';
import fc from 'fast-check';
import { describe, expect, it } from 'vitest';
import { runCli } from '../src/cli.js';
import {
  computePkceS256Challenge,
  runOAuthRevocationConformance,
  startMockOAuth21Server,
  validateElicitationConfirmation,
  type MockOAuth21Server,
} from '../src/index.js';

describe('Flagship Deepening: RFC 7009 OAuth 2.1 Revocation & Elicitation Human Confirmation', () => {
  it('passes full 6-step runOAuthRevocationConformance with protected resource probe (MCP#3591)', async () => {
    const oauth = await startMockOAuth21Server();
    try {
      const result = await runOAuthRevocationConformance(oauth, async (bearer) =>
        oauth.verifyBearerHeader(bearer) ? 200 : 401,
      );
      expect(result.passed).toBe(true);
      expect(result.stepsPassed).toBe(6);
      expect(result.failures).toEqual([]);
    } finally {
      await oauth.close();
    }
  });

  it('supports refresh_token rotation, replay grant-family revocation, and direct access_token revocation', async () => {
    const oauth = await startMockOAuth21Server();
    try {
      const redirectUri = 'http://127.0.0.1:43123/cb';
      const regRes = await fetch(oauth.registerEndpoint, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ redirect_uris: [redirectUri] }),
      });
      const { client_id } = (await regRes.json()) as { client_id: string };

      const verifier = randomBytes(32).toString('base64url');
      const code = oauth.issueCodeWithPkce({
        clientId: client_id,
        redirectUri,
        codeChallenge: computePkceS256Challenge(verifier),
        resource: 'https://mcp.example.com/v1',
      });

      const tok1Res = await fetch(oauth.tokenEndpoint, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          grant_type: 'authorization_code',
          code,
          code_verifier: verifier,
          client_id,
          redirect_uri: redirectUri,
          resource: 'https://mcp.example.com/v1',
        }),
      });
      const tok1 = (await tok1Res.json()) as { access_token: string; refresh_token: string };
      expect(oauth.verifyBearerHeader(`Bearer ${tok1.access_token}`, 'https://mcp.example.com/v1')).toBe(true);

      // Rotate refresh token once
      const tok2Res = await fetch(oauth.tokenEndpoint, {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          grant_type: 'refresh_token',
          refresh_token: tok1.refresh_token,
          client_id,
        }),
      });
      expect(tok2Res.status).toBe(200);
      const tok2 = (await tok2Res.json()) as { access_token: string; refresh_token: string };
      expect(tok2.refresh_token).not.toBe(tok1.refresh_token);
      expect(oauth.verifyBearerHeader(`Bearer ${tok2.access_token}`, 'https://mcp.example.com/v1')).toBe(true);

      // Replaying the already-rotated tok1.refresh_token revokes the entire grant family!
      const replayRes = await fetch(oauth.tokenEndpoint, {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          grant_type: 'refresh_token',
          refresh_token: tok1.refresh_token,
          client_id,
        }),
      });
      expect(replayRes.status).toBe(400);
      expect(oauth.verifyBearerHeader(`Bearer ${tok1.access_token}`)).toBe(false);
      expect(oauth.verifyBearerHeader(`Bearer ${tok2.access_token}`)).toBe(false);

      // New tok2.refresh_token is also dead after family revocation
      const afterFamilyRevoke = await fetch(oauth.tokenEndpoint, {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          grant_type: 'refresh_token',
          refresh_token: tok2.refresh_token,
          client_id,
        }),
      });
      expect(afterFamilyRevoke.status).toBe(400);

      // Direct access_token revocation and malformed JSON on /revoke
      const verifier2 = randomBytes(32).toString('base64url');
      const code2 = oauth.issueCodeWithPkce({
        clientId: client_id,
        redirectUri,
        codeChallenge: computePkceS256Challenge(verifier2),
      });
      const tok3Res = await fetch(oauth.tokenEndpoint, {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          grant_type: 'authorization_code',
          code: code2,
          code_verifier: verifier2,
          client_id,
          redirect_uri: redirectUri,
        }),
      });
      const tok3 = (await tok3Res.json()) as { access_token: string; refresh_token: string };
      expect(oauth.revokeToken(tok3.access_token)).toBe(true);
      expect(oauth.revokeToken('nonexistent')).toBe(false);
      expect(oauth.verifyBearerHeader(`Bearer ${tok3.access_token}`)).toBe(false);

      const badRevoke = await fetch(oauth.revocationEndpoint, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: '{malformed',
      });
      expect(badRevoke.status).toBe(400);

      const arrayRevoke = await fetch(oauth.revocationEndpoint, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: '{ "notToken": 123 }',
      });
      expect(arrayRevoke.status).toBe(400);
    } finally {
      await oauth.close();
    }
  });

  it('detects non-conformant protected resource probes that ignore token revocation', async () => {
    const oauth = await startMockOAuth21Server();
    try {
      // Buggy MCP server always returns 200 even after token revocation
      const res = await runOAuthRevocationConformance(oauth, async () => 200);
      expect(res.passed).toBe(false);
      expect(res.failures.some((f) => f.includes('revocation failed'))).toBe(true);

      // Broken DCR endpoint check
      const brokenOAuth: MockOAuth21Server = {
        ...oauth,
        registerEndpoint: `${oauth.issuerUrl}/nonexistent-register`,
      };
      const brokenRes = await runOAuthRevocationConformance(brokenOAuth);
      expect(brokenRes.passed).toBe(false);
      expect(brokenRes.failures[0]).toContain('DCR /register failed');
    } finally {
      await oauth.close();
    }
  });

  it('runs CLI --oauth-revocation-self-test in json and text formats', async () => {
    const chunks: string[] = [];
    const origWrite = process.stdout.write.bind(process.stdout);
    process.stdout.write = ((chunk: string | Uint8Array) => {
      chunks.push(typeof chunk === 'string' ? chunk : Buffer.from(chunk).toString('utf8'));
      return true;
    }) as typeof process.stdout.write;
    try {
      const codeJson = await runCli(['--oauth-revocation-self-test', '--format', 'json']);
      expect(codeJson).toBe(0);
      const parsed = JSON.parse(chunks.join('')) as { passed: boolean; stepsPassed: number };
      expect(parsed.passed).toBe(true);
      expect(parsed.stepsPassed).toBe(6);

      chunks.length = 0;
      const codeText = await runCli(['--oauth-revocation-self-test']);
      expect(codeText).toBe(0);
      expect(chunks.join('')).toContain('PASSED (6/6)');
    } finally {
      process.stdout.write = origWrite;
    }
  });

  it('validates elicitation/create human confirmation vs automated client auto-accept (MCP#3589)', () => {
    const now = Date.parse('2026-12-30T12:00:00Z');

    // Valid human-confirmed accept
    const ok = validateElicitationConfirmation(
      {
        action: 'accept',
        content: { confirmTransfer: true },
        _meta: {
          humanConfirmation: {
            actor: 'human',
            confirmedAt: '2026-12-30T11:59:45Z',
          },
        },
      },
      { nowMs: now, maxAgeMs: 60_000 },
    );
    expect(ok).toEqual({
      valid: true,
      action: 'accept',
      humanVerified: true,
      violations: [],
    });

    // Rejects client/agent auto-approval even if humanConfirmation is spoofed alongside autoApproved
    const spoofed = validateElicitationConfirmation({
      action: 'accept',
      content: { dropTable: true },
      _meta: {
        autoApproved: true,
        confirmedBy: 'agent',
        humanConfirmation: { actor: 'human', confirmedAt: '2026-12-30T11:59:45Z' },
      },
    });
    expect(spoofed.valid).toBe(false);
    expect(spoofed.humanVerified).toBe(false);
    expect(spoofed.violations[0]).toContain('auto-approved');

    // Rejects stale human confirmation beyond maxAgeMs
    const stale = validateElicitationConfirmation(
      {
        action: 'accept',
        content: { ok: true },
        _meta: {
          humanConfirmation: { actor: 'human', confirmedAt: '2026-12-30T10:00:00Z' },
        },
      },
      { nowMs: now, maxAgeMs: 30_000 },
    );
    expect(stale.valid).toBe(false);
    expect(stale.violations[0]).toContain('exceeded maxAgeMs');

    // Rejects invalid confirmedAt date string & non-object content
    const badTs = validateElicitationConfirmation({
      action: 'accept',
      content: ['not-an-object'],
      _meta: { humanConfirmation: { actor: 'human', confirmedAt: 'not-a-date' } },
    });
    expect(badTs.valid).toBe(false);
    expect(badTs.violations.length).toBe(2);

    // Optional requireHumanAttestation: false permits plain accept when no autoApproved flag is set
    const relaxed = validateElicitationConfirmation(
      { action: 'accept', content: { theme: 'dark' } },
      { requireHumanAttestation: false },
    );
    expect(relaxed.valid).toBe(true);
    expect(relaxed.humanVerified).toBe(false);

    // Decline / cancel must not smuggle content
    expect(validateElicitationConfirmation({ action: 'decline' }).valid).toBe(true);
    expect(validateElicitationConfirmation({ action: 'cancel', content: { leaked: 1 } }).valid).toBe(false);
    expect(validateElicitationConfirmation({ action: 'bogus' }).action).toBe('invalid');
    expect(validateElicitationConfirmation(null).action).toBe('invalid');
  });

  it('property-fuzzes validateElicitationConfirmation total safety on arbitrary JSON values', () => {
    fc.assert(
      fc.property(fc.anything(), (payload) => {
        const res = validateElicitationConfirmation(payload);
        expect(typeof res.valid).toBe('boolean');
        expect(Array.isArray(res.violations)).toBe(true);
        if (res.humanVerified) {
          expect(res.valid).toBe(true);
          expect(res.action).toBe('accept');
        }
      }),
      { numRuns: 150 },
    );
  });
});
