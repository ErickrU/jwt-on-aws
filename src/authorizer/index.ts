import { CognitoJwtVerifier } from 'aws-jwt-verify';
import type {
  APIGatewayRequestAuthorizerEventV2,
  APIGatewaySimpleAuthorizerResult,
  APIGatewaySimpleAuthorizerWithContextResult,
} from 'aws-lambda';
import type { AuthContext } from '../lib/identity';

/**
 * Lambda authorizer for GET /custom/me: the JWT verification the native
 * authorizer does for you, written out in code.
 *
 * aws-jwt-verify (AWS's own library) performs the full check:
 *   1. decode the header, read `kid`
 *   2. fetch {issuer}/.well-known/jwks.json (cached across warm invocations),
 *      pick the key with that `kid`
 *   3. verify the RS256 signature over `<header>.<payload>`
 *   4. check `iss` is our user pool, `token_use` is "access",
 *      `client_id` is our app client, and `exp` is in the future
 *
 * Any failure throws, and the request is denied.
 */
export const verifier = CognitoJwtVerifier.create({
  userPoolId: requireEnv('USER_POOL_ID'),
  tokenUse: 'access', // reject ID tokens: they identify the user to the client, not to APIs
  clientId: requireEnv('CLIENT_ID'),
});

type Result = APIGatewaySimpleAuthorizerResult | APIGatewaySimpleAuthorizerWithContextResult<AuthContext>;

export const handler = async (event: APIGatewayRequestAuthorizerEventV2): Promise<Result> => {
  // HTTP API lower-cases header names.
  const token = bearerToken(event.headers?.authorization);
  if (!token) {
    return deny('no bearer token in the Authorization header');
  }

  try {
    const payload = await verifier.verify(token);

    // Whatever we return as `context` shows up in the backend as
    // event.requestContext.authorizer.lambda. Forward only what handlers need.
    return {
      isAuthorized: true,
      context: {
        sub: payload.sub,
        username: payload.username,
        groups: payload['cognito:groups'] ?? [],
        scope: payload.scope,
        exp: payload.exp,
      },
    };
  } catch (err) {
    // Never log the token itself; the reason is enough to debug.
    return deny(err instanceof Error ? err.message : String(err));
  }
};

function bearerToken(header: string | undefined): string | undefined {
  const match = header?.match(/^Bearer\s+(\S+)$/i);
  return match?.[1];
}

function deny(reason: string): APIGatewaySimpleAuthorizerResult {
  console.warn(`JWT rejected: ${reason}`);
  return { isAuthorized: false };
}

function requireEnv(name: string): string {
  const value = process.env[name];
  if (!value) throw new Error(`Missing required environment variable ${name}`);
  return value;
}
