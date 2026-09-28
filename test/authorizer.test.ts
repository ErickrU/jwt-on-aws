import type { APIGatewayRequestAuthorizerEventV2 } from 'aws-lambda';
import { beforeAll, describe, expect, it, vi } from 'vitest';
import { FakeCognitoIssuer } from './helpers/fake-issuer';

// The authorizer builds its verifier from env at import time, like in Lambda,
// so the env has to exist before the module is imported. vi.hoisted runs first.
const env = vi.hoisted(() => {
  process.env.USER_POOL_ID = 'us-east-1_TESTPOOL01';
  process.env.CLIENT_ID = 'demo-client-id-1234567890';
  return { userPoolId: process.env.USER_POOL_ID, clientId: process.env.CLIENT_ID };
});

import { handler, verifier } from '../src/authorizer';

const issuer = new FakeCognitoIssuer('us-east-1', env.userPoolId, env.clientId);

beforeAll(() => {
  // Preload the JWKS so no request ever leaves the test process.
  verifier.cacheJwks(issuer.jwks());
  vi.spyOn(console, 'warn').mockImplementation(() => undefined);
});

function request(authorization?: string): APIGatewayRequestAuthorizerEventV2 {
  return {
    version: '2.0',
    type: 'REQUEST',
    routeKey: 'GET /custom/me',
    rawPath: '/custom/me',
    rawQueryString: '',
    headers: authorization ? { authorization } : {},
    identitySource: authorization ? [authorization] : [],
  } as unknown as APIGatewayRequestAuthorizerEventV2;
}

describe('Lambda authorizer', () => {
  it('accepts a genuine access token and forwards the identity as context', async () => {
    const token = issuer.accessToken({ 'cognito:groups': ['admin'] });

    const result = await handler(request(`Bearer ${token}`));

    expect(result.isAuthorized).toBe(true);
    expect('context' in result && result.context).toMatchObject({
      sub: '3f2f4a1e-0000-4000-8000-000000000001',
      username: 'alice',
      groups: ['admin'],
      scope: 'aws.cognito.signin.user.admin',
    });
  });

  it('defaults groups to an empty array when the claim is absent', async () => {
    const result = await handler(request(`Bearer ${issuer.accessToken()}`));

    expect(result.isAuthorized).toBe(true);
    expect('context' in result && result.context.groups).toEqual([]);
  });

  it('accepts the scheme case-insensitively', async () => {
    const result = await handler(request(`bearer ${issuer.accessToken()}`));
    expect(result.isAuthorized).toBe(true);
  });

  it('rejects a missing or malformed Authorization header', async () => {
    expect((await handler(request())).isAuthorized).toBe(false);
    expect((await handler(request('Basic abc'))).isAuthorized).toBe(false);
    expect((await handler(request(issuer.accessToken()))).isAuthorized).toBe(false); // no "Bearer "
    expect((await handler(request('Bearer not.a.jwt'))).isAuthorized).toBe(false);
  });

  it('rejects a token whose payload was edited after signing', async () => {
    // bob keeps the genuine signature but promotes himself in the payload.
    const [header, payload, signature] = issuer.accessToken({ username: 'bob' }).split('.');
    const claims = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
    const forgedPayload = Buffer.from(JSON.stringify({ ...claims, 'cognito:groups': ['admin'] })).toString(
      'base64url',
    );

    const result = await handler(request(`Bearer ${header}.${forgedPayload}.${signature}`));

    expect(result.isAuthorized).toBe(false);
  });

  it('rejects a token signed with a key that is not in the JWKS (even with a known kid)', async () => {
    const token = issuer.accessToken({}, FakeCognitoIssuer.rogueKey());
    expect((await handler(request(`Bearer ${token}`))).isAuthorized).toBe(false);
  });

  it('rejects an expired token', async () => {
    const past = Math.floor(Date.now() / 1000) - 60;
    const token = issuer.accessToken({ exp: past });
    expect((await handler(request(`Bearer ${token}`))).isAuthorized).toBe(false);
  });

  it('rejects a token issued for a different app client', async () => {
    const token = issuer.accessToken({ client_id: 'some-other-app' });
    expect((await handler(request(`Bearer ${token}`))).isAuthorized).toBe(false);
  });

  it('rejects a token from a different user pool', async () => {
    const token = issuer.accessToken({ iss: 'https://cognito-idp.us-east-1.amazonaws.com/us-east-1_OTHERPOOL' });
    expect((await handler(request(`Bearer ${token}`))).isAuthorized).toBe(false);
  });

  it('rejects a genuine ID token, because APIs should only accept access tokens', async () => {
    const token = issuer.idToken();
    expect((await handler(request(`Bearer ${token}`))).isAuthorized).toBe(false);
  });
});
