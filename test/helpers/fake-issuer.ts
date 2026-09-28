import { createSign, generateKeyPairSync, type JsonWebKey, type KeyObject } from 'node:crypto';
import type { Jwks } from 'aws-jwt-verify/jwk';

/**
 * A stand-in for Cognito that runs entirely offline.
 *
 * It does what any JWT issuer does: holds an RSA private key, signs
 * `base64url(header).base64url(payload)` with RSASSA-PKCS1-v1_5 + SHA-256
 * ("RS256"), and publishes the matching public key in a JWKS under a `kid`.
 * The authorizer under test is pointed at this JWKS instead of the network.
 */
export class FakeCognitoIssuer {
  readonly kid = 'demo-key-2026';
  readonly issuer: string;
  private readonly privateKey: KeyObject;
  private readonly publicKey: KeyObject;

  constructor(
    readonly region: string,
    readonly userPoolId: string,
    readonly clientId: string,
  ) {
    this.issuer = `https://cognito-idp.${region}.amazonaws.com/${userPoolId}`;
    ({ privateKey: this.privateKey, publicKey: this.publicKey } = generateKeyPairSync('rsa', {
      modulusLength: 2048,
    }));
  }

  /** What Cognito serves at {issuer}/.well-known/jwks.json. */
  jwks(): Jwks {
    const jwk = this.publicKey.export({ format: 'jwk' }) as JsonWebKey & { kty: string };
    return { keys: [{ ...jwk, kid: this.kid, alg: 'RS256', use: 'sig' }] };
  }

  /** A Cognito-shaped access token, valid for 15 minutes unless overridden. */
  accessToken(overrides: Record<string, unknown> = {}, signWith: KeyObject = this.privateKey): string {
    const now = Math.floor(Date.now() / 1000);
    return sign(
      { kid: this.kid, alg: 'RS256' },
      {
        sub: '3f2f4a1e-0000-4000-8000-000000000001',
        iss: this.issuer,
        client_id: this.clientId,
        origin_jti: 'origin-jti',
        event_id: 'event-id',
        token_use: 'access',
        scope: 'aws.cognito.signin.user.admin',
        auth_time: now,
        iat: now,
        exp: now + 15 * 60,
        jti: 'jti-1',
        username: 'alice',
        ...overrides,
      },
      signWith,
    );
  }

  /** A Cognito-shaped ID token: `aud` instead of `client_id`, `token_use: "id"`, no `scope`. */
  idToken(overrides: Record<string, unknown> = {}): string {
    const now = Math.floor(Date.now() / 1000);
    return sign(
      { kid: this.kid, alg: 'RS256' },
      {
        sub: '3f2f4a1e-0000-4000-8000-000000000001',
        iss: this.issuer,
        aud: this.clientId,
        token_use: 'id',
        'cognito:username': 'alice',
        auth_time: now,
        iat: now,
        exp: now + 15 * 60,
        ...overrides,
      },
      this.privateKey,
    );
  }

  /** A private key that is NOT behind any kid in the JWKS. */
  static rogueKey(): KeyObject {
    return generateKeyPairSync('rsa', { modulusLength: 2048 }).privateKey;
  }
}

function sign(header: Record<string, unknown>, payload: Record<string, unknown>, key: KeyObject): string {
  const encode = (value: unknown) => Buffer.from(JSON.stringify(value)).toString('base64url');
  const signingInput = `${encode(header)}.${encode(payload)}`;
  const signature = createSign('RSA-SHA256').update(signingInput).sign(key).toString('base64url');
  return `${signingInput}.${signature}`;
}
