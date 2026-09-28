/**
 * End-to-end demo. Run after `npm run deploy`:
 *
 *   npm run demo
 *
 * 1. Creates two users in the deployed user pool: alice (admin group) and bob.
 * 2. Logs in as both and shows what is actually inside a JWT.
 * 3. Calls every route with valid, missing, forged and wrong-type tokens and
 *    prints the HTTP status each one gets.
 *
 * Needs AWS credentials with cognito-idp:Admin* permissions on the demo pool
 * (the same credentials you deployed with are fine).
 */
import { readFileSync } from 'node:fs';
import { randomBytes } from 'node:crypto';
import {
  AdminAddUserToGroupCommand,
  AdminCreateUserCommand,
  AdminSetUserPasswordCommand,
  CognitoIdentityProviderClient,
  InitiateAuthCommand,
  UsernameExistsException,
} from '@aws-sdk/client-cognito-identity-provider';

interface StackOutputs {
  ApiUrl: string;
  Region: string;
  UserPoolId: string;
  UserPoolClientId: string;
  Issuer: string;
  JwksUrl: string;
}

interface Tokens {
  accessToken: string;
  idToken: string;
  refreshToken: string;
  expiresInSeconds: number;
}

async function main(): Promise<void> {
  const out = loadOutputs();
  const cognito = new CognitoIdentityProviderClient({ region: out.Region });

  heading('JWT on AWS — end-to-end demo');
  console.log(`API:     ${out.ApiUrl}`);
  console.log(`Issuer:  ${out.Issuer}`);
  console.log(`JWKS:    ${out.JwksUrl}`);

  // ── 1. Users ──────────────────────────────────────────────────────────────
  heading('1. Demo users');
  const password = strongPassword();
  await ensureUser(cognito, out.UserPoolId, 'alice', password, ['admin']);
  await ensureUser(cognito, out.UserPoolId, 'bob', password, []);
  console.log('  alice  → in group "admin"');
  console.log('  bob    → no groups');

  // ── 2. Tokens ─────────────────────────────────────────────────────────────
  heading('2. Log in as alice (USER_PASSWORD_AUTH) and look inside the token');
  const alice = await login(cognito, out.UserPoolClientId, 'alice', password);
  const bob = await login(cognito, out.UserPoolClientId, 'bob', password);

  const { header, payload } = decodeJwt(alice.accessToken);
  console.log(`  Access token (${alice.expiresInSeconds}s validity), three base64url parts joined by dots:`);
  console.log(`    ${truncate(alice.accessToken, 100)}`);
  console.log('\n  Header — tells the verifier WHICH public key to fetch from the JWKS:');
  console.log(indent(JSON.stringify(header, null, 2), 4));
  console.log('\n  Payload — the claims that the authorizers validate and the handlers read:');
  console.log(indent(JSON.stringify(payload, null, 2), 4));
  console.log(`\n  exp = ${payload.exp} → ${new Date(Number(payload.exp) * 1000).toISOString()}`);
  console.log(
    '\n  Decoding is not verifying: anyone can base64-decode a JWT. Only checking the\n' +
      '  signature against the public key in the JWKS proves the issuer really minted it.',
  );

  // ── 3. Calls ──────────────────────────────────────────────────────────────
  heading('3. Calling the API');

  // Same signature, edited payload: a JWT's signature covers header + payload,
  // so any change (here: bob promoting himself) invalidates it.
  const forgedBob = forge(bob.accessToken, { 'cognito:groups': ['admin'] });

  const calls: Array<[label: string, path: string, token?: string]> = [
    ['no token', '/public'],
    ['no token', '/me'],
    ['ID token', '/me', alice.idToken],
    ['garbage', '/me', 'not.a.jwt'],
    ['alice', '/me', alice.accessToken],
    ['alice', '/admin', alice.accessToken],
    ['bob', '/admin', bob.accessToken],
    ['bob, forged admin claim', '/admin', forgedBob],
    ['no token', '/custom/me'],
    ['bob, forged admin claim', '/custom/me', forgedBob],
    ['alice', '/custom/me', alice.accessToken],
  ];

  for (const [label, path, token] of calls) {
    const { status, body } = await call(out.ApiUrl, path, token);
    console.log(`  GET ${path.padEnd(11)} ${`(${label})`.padEnd(26)} → ${status}  ${summarize(body)}`);
  }

  console.log('\n  401 = the authorizer rejected the token (or there was none).');
  console.log('  403 = valid token, but not allowed: from our handler (/admin) or from the');
  console.log('        Lambda authorizer (HTTP APIs turn `isAuthorized: false` into 403).');

  // ── 4. DIY ────────────────────────────────────────────────────────────────
  heading('4. Try it yourself (token valid for 15 minutes)');
  console.log(`  export TOKEN='${alice.accessToken}'`);
  console.log(`  curl -s -H "Authorization: Bearer $TOKEN" ${out.ApiUrl}/me | jq`);
  console.log(`  curl -s ${out.JwksUrl} | jq   # the public keys used to verify it`);
  console.log();
}

// ── Cognito helpers ─────────────────────────────────────────────────────────

async function ensureUser(
  cognito: CognitoIdentityProviderClient,
  userPoolId: string,
  username: string,
  password: string,
  groups: string[],
): Promise<void> {
  try {
    await cognito.send(
      new AdminCreateUserCommand({
        UserPoolId: userPoolId,
        Username: username,
        MessageAction: 'SUPPRESS', // no invitation email; we set the password right away
      }),
    );
  } catch (err) {
    if (!(err instanceof UsernameExistsException)) throw err;
  }

  // Permanent password → user goes straight to CONFIRMED, no "change password" challenge.
  await cognito.send(
    new AdminSetUserPasswordCommand({
      UserPoolId: userPoolId,
      Username: username,
      Password: password,
      Permanent: true,
    }),
  );

  for (const group of groups) {
    await cognito.send(
      new AdminAddUserToGroupCommand({ UserPoolId: userPoolId, Username: username, GroupName: group }),
    );
  }
}

async function login(
  cognito: CognitoIdentityProviderClient,
  clientId: string,
  username: string,
  password: string,
): Promise<Tokens> {
  const res = await cognito.send(
    new InitiateAuthCommand({
      ClientId: clientId,
      AuthFlow: 'USER_PASSWORD_AUTH',
      AuthParameters: { USERNAME: username, PASSWORD: password },
    }),
  );
  const r = res.AuthenticationResult;
  if (!r?.AccessToken || !r.IdToken || !r.RefreshToken) {
    throw new Error(`Login for ${username} did not return tokens (challenge: ${res.ChallengeName ?? 'none'})`);
  }
  return {
    accessToken: r.AccessToken,
    idToken: r.IdToken,
    refreshToken: r.RefreshToken,
    expiresInSeconds: r.ExpiresIn ?? 0,
  };
}

// ── JWT helpers (decoding only; verification is the authorizers' job) ───────

function decodeJwt(token: string): { header: Record<string, unknown>; payload: Record<string, unknown> } {
  const [header, payload] = token.split('.');
  return { header: decodePart(header), payload: decodePart(payload) };
}

function decodePart(part: string | undefined): Record<string, unknown> {
  if (!part) throw new Error('Malformed JWT');
  return JSON.parse(Buffer.from(part, 'base64url').toString('utf8'));
}

/** Re-encodes the payload with extra claims but keeps the ORIGINAL signature. */
function forge(token: string, extraClaims: Record<string, unknown>): string {
  const [header, payload, signature] = token.split('.');
  const edited = { ...decodePart(payload), ...extraClaims };
  const encoded = Buffer.from(JSON.stringify(edited)).toString('base64url');
  return `${header}.${encoded}.${signature}`;
}

// ── HTTP + output helpers ───────────────────────────────────────────────────

async function call(apiUrl: string, path: string, token?: string): Promise<{ status: number; body: string }> {
  const res = await fetch(`${apiUrl}${path}`, {
    headers: token ? { authorization: `Bearer ${token}` } : {},
  });
  return { status: res.status, body: await res.text() };
}

function loadOutputs(): StackOutputs {
  const file = process.env.CDK_OUTPUTS_FILE ?? 'cdk-outputs.json';
  let raw: Record<string, Partial<StackOutputs>>;
  try {
    raw = JSON.parse(readFileSync(file, 'utf8'));
  } catch {
    throw new Error(`Could not read ${file}. Run "npm run deploy" first (it writes the stack outputs there).`);
  }
  const stack = Object.values(raw)[0];
  for (const key of ['ApiUrl', 'Region', 'UserPoolId', 'UserPoolClientId', 'Issuer', 'JwksUrl'] as const) {
    if (!stack?.[key]) throw new Error(`Output ${key} missing from ${file}`);
  }
  return stack as StackOutputs;
}

/** Meets Cognito's default policy (8+ chars, upper, lower, digit, symbol). Never printed. */
function strongPassword(): string {
  return `Aa1!${randomBytes(18).toString('base64url')}`;
}

function summarize(body: string): string {
  try {
    const parsed = JSON.parse(body) as Record<string, unknown>;
    const text = String(parsed.message ?? parsed.error ?? body);
    return truncate(text, 70);
  } catch {
    return truncate(body, 70);
  }
}

function heading(text: string): void {
  console.log(`\n${text}\n${'─'.repeat(text.length)}`);
}

function indent(text: string, spaces: number): string {
  const pad = ' '.repeat(spaces);
  return text
    .split('\n')
    .map((line) => pad + line)
    .join('\n');
}

function truncate(text: string, max: number): string {
  return text.length > max ? `${text.slice(0, max)}…` : text;
}

main().catch((err: unknown) => {
  console.error(`\n✖ ${err instanceof Error ? err.message : String(err)}`);
  process.exit(1);
});
