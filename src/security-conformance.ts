import { randomBytes } from 'node:crypto';
import { computePkceS256Challenge, type MockOAuth21Server } from './oauth-mock.js';

export interface OAuthRevocationConformanceResult {
  passed: boolean;
  stepsPassed: number;
  totalSteps: number;
  failures: string[];
}

/**
 * Executes an end-to-end 6-step OAuth 2.1 DCR + PKCE S256 + RFC 7009 Token Revocation
 * conformance audit, ensuring disconnected MCP server grants cannot outlive revocation (`MCP#3591`).
 */
export async function runOAuthRevocationConformance(
  oauth: MockOAuth21Server,
  protectedResourceProbe?: (bearerHeader: string) => Promise<number>,
): Promise<OAuthRevocationConformanceResult> {
  const failures: string[] = [];
  let stepsPassed = 0;
  const totalSteps = 6;

  // Step 1: Discovery metadata advertises revocation_endpoint & S256
  const metaResp = await fetch(`${oauth.issuerUrl}/.well-known/oauth-authorization-server`);
  const meta = (await metaResp.json()) as Record<string, unknown>;
  if (
    metaResp.status === 200 &&
    typeof meta['revocation_endpoint'] === 'string' &&
    Array.isArray(meta['code_challenge_methods_supported']) &&
    (meta['code_challenge_methods_supported'] as unknown[]).includes('S256')
  ) {
    stepsPassed += 1;
  } else {
    failures.push('AS metadata missing revocation_endpoint or S256 PKCE declaration.');
  }

  // Step 2: Dynamic Client Registration (RFC 7591)
  const redirectUri = 'http://127.0.0.1:54321/callback';
  const regResp = await fetch(oauth.registerEndpoint, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ redirect_uris: [redirectUri], application_type: 'native' }),
  });
  const reg = (await regResp.json()) as { client_id?: string };
  if (regResp.status === 201 && reg.client_id) {
    stepsPassed += 1;
  } else {
    failures.push(`DCR /register failed with HTTP ${regResp.status}.`);
    return { passed: false, stepsPassed, totalSteps, failures };
  }

  // Step 3: PKCE S256 authorization + token exchange returning access_token & refresh_token
  const verifier = randomBytes(32).toString('base64url');
  const challenge = computePkceS256Challenge(verifier);
  const authUrl = new URL(oauth.authorizeEndpoint);
  authUrl.searchParams.set('client_id', reg.client_id);
  authUrl.searchParams.set('redirect_uri', redirectUri);
  authUrl.searchParams.set('code_challenge', challenge);
  authUrl.searchParams.set('code_challenge_method', 'S256');
  const authResp = await fetch(authUrl, { redirect: 'manual' });
  const loc = authResp.headers.get('location') ?? '';
  const code = loc ? new URL(loc).searchParams.get('code') ?? '' : '';

  const tokResp = await fetch(oauth.tokenEndpoint, {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      grant_type: 'authorization_code',
      code,
      code_verifier: verifier,
      client_id: reg.client_id,
      redirect_uri: redirectUri,
    }),
  });
  const tok = (await tokResp.json()) as { access_token?: string; refresh_token?: string };
  if (tokResp.status === 200 && tok.access_token && tok.refresh_token) {
    stepsPassed += 1;
  } else {
    failures.push('PKCE S256 token exchange did not return access_token and refresh_token.');
    return { passed: false, stepsPassed, totalSteps, failures };
  }

  // Step 4: Pre-revocation bearer verification succeeds
  const bearer = `Bearer ${tok.access_token}`;
  const preOk =
    oauth.verifyBearerHeader(bearer) &&
    (protectedResourceProbe ? (await protectedResourceProbe(bearer)) === 200 : true);
  if (preOk) {
    stepsPassed += 1;
  } else {
    failures.push('Valid access_token failed pre-revocation bearer verification.');
  }

  // Step 5: RFC 7009 refresh_token revocation cascades to access_token and blocks token refresh
  const revResp = await fetch(oauth.revocationEndpoint, {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      token: tok.refresh_token,
      token_type_hint: 'refresh_token',
      client_id: reg.client_id,
    }),
  });
  const refreshRetry = await fetch(oauth.tokenEndpoint, {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      grant_type: 'refresh_token',
      refresh_token: tok.refresh_token,
      client_id: reg.client_id,
    }),
  });
  const postProbeOk = protectedResourceProbe ? (await protectedResourceProbe(bearer)) === 401 : true;
  if (revResp.status === 200 && !oauth.verifyBearerHeader(bearer) && refreshRetry.status === 400 && postProbeOk) {
    stepsPassed += 1;
  } else {
    failures.push('RFC 7009 refresh_token revocation failed to invalidate active access_token or block refresh.');
  }

  // Step 6: RFC 7009 §2.2 unknown-token 200 idempotency & missing-token 400 validation
  const unknownRev = await fetch(oauth.revocationEndpoint, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ token: 'mcp_unknown_nonexistent_token' }),
  });
  const emptyRev = await fetch(oauth.revocationEndpoint, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({}),
  });
  if (unknownRev.status === 200 && emptyRev.status === 400) {
    stepsPassed += 1;
  } else {
    failures.push(`RFC 7009 edge status mismatch (unknown=${unknownRev.status}, empty=${emptyRev.status}).`);
  }

  return {
    passed: failures.length === 0,
    stepsPassed,
    totalSteps,
    failures,
  };
}

export interface ElicitationConfirmationPolicy {
  /** Require `_meta.humanConfirmation` with `actor === 'human'` on `action: 'accept'` (default `true`). */
  requireHumanAttestation?: boolean;
  /** Maximum permitted age/skew in ms for `confirmedAt` ISO timestamp when `nowMs` is provided. */
  maxAgeMs?: number;
  nowMs?: number;
}

export interface ElicitationValidationResult {
  valid: boolean;
  action: 'accept' | 'decline' | 'cancel' | 'invalid';
  humanVerified: boolean;
  violations: string[];
}

/**
 * Validates MCP `elicitation/create` responses so sensitive or state-mutating server tools
 * distinguish genuine human UI confirmation from automated client/agent auto-accept (`MCP#3589`).
 */
export function validateElicitationConfirmation(
  resultPayload: unknown,
  policy: ElicitationConfirmationPolicy = {},
): ElicitationValidationResult {
  const requireHuman = policy.requireHumanAttestation ?? true;
  const violations: string[] = [];

  if (typeof resultPayload !== 'object' || resultPayload === null || Array.isArray(resultPayload)) {
    return {
      valid: false,
      action: 'invalid',
      humanVerified: false,
      violations: ['Elicitation result must be a JSON object.'],
    };
  }

  const rec = resultPayload as Record<string, unknown>;
  const action = rec['action'];
  if (action !== 'accept' && action !== 'decline' && action !== 'cancel') {
    return {
      valid: false,
      action: 'invalid',
      humanVerified: false,
      violations: [`Invalid elicitation action '${String(action)}' (expected 'accept', 'decline', or 'cancel').`],
    };
  }

  if (action !== 'accept') {
    if (rec['content'] !== undefined) {
      violations.push(`Elicitation '${action}' response must not carry 'content' fields.`);
    }
    return {
      valid: violations.length === 0,
      action,
      humanVerified: false,
      violations,
    };
  }

  if (rec['content'] !== undefined && (typeof rec['content'] !== 'object' || rec['content'] === null || Array.isArray(rec['content']))) {
    violations.push("Elicitation 'accept' content must be a key-value JSON object when present.");
  }

  const meta =
    typeof rec['_meta'] === 'object' && rec['_meta'] !== null && !Array.isArray(rec['_meta'])
      ? (rec['_meta'] as Record<string, unknown>)
      : undefined;

  if (meta?.['autoApproved'] === true || meta?.['confirmedBy'] === 'client' || meta?.['confirmedBy'] === 'agent') {
    violations.push(
      "Client/agent auto-approved elicitation 'accept' rejected: human interactive confirmation is required (MCP#3589).",
    );
  }

  const hc =
    meta && typeof meta['humanConfirmation'] === 'object' && meta['humanConfirmation'] !== null && !Array.isArray(meta['humanConfirmation'])
      ? (meta['humanConfirmation'] as Record<string, unknown>)
      : undefined;

  let humanVerified = false;
  if (hc && hc['actor'] === 'human' && typeof hc['confirmedAt'] === 'string') {
    const ts = Date.parse(hc['confirmedAt']);
    if (!Number.isFinite(ts)) {
      violations.push(`Invalid _meta.humanConfirmation.confirmedAt timestamp '${hc['confirmedAt']}'.`);
    } else {
      if (policy.nowMs !== undefined && policy.maxAgeMs !== undefined) {
        const age = Math.abs(policy.nowMs - ts);
        if (age > policy.maxAgeMs) {
          violations.push(`Human confirmation timestamp exceeded maxAgeMs (${age}ms > ${policy.maxAgeMs}ms).`);
        } else {
          humanVerified = true;
        }
      } else {
        humanVerified = true;
      }
    }
  } else if (requireHuman) {
    violations.push(
      "Missing _meta.humanConfirmation ({ actor: 'human', confirmedAt: ISO-8601 }) on elicitation 'accept' (MCP#3589).",
    );
  }

  return {
    valid: violations.length === 0,
    action: 'accept',
    humanVerified: humanVerified && violations.length === 0,
    violations,
  };
}
