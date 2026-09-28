import type {
  APIGatewayProxyEventV2WithJWTAuthorizer,
  APIGatewayProxyEventV2WithLambdaAuthorizer,
} from 'aws-lambda';

/** What our Lambda authorizer forwards to the backend after verifying a token. */
export interface AuthContext {
  sub: string;
  username: string;
  groups: string[];
  scope?: string;
  /** Unix seconds. */
  exp: number;
}

/** The two event shapes a route in this API can receive, depending on its authorizer. */
export type AuthorizedEvent =
  | APIGatewayProxyEventV2WithJWTAuthorizer
  | APIGatewayProxyEventV2WithLambdaAuthorizer<AuthContext>;

export interface Identity extends AuthContext {
  verifiedBy: 'api-gateway-jwt-authorizer' | 'lambda-authorizer';
}

/**
 * Normalizes "who is calling" regardless of which authorizer verified the token.
 *
 * - Native JWT authorizer: claims arrive in `requestContext.authorizer.jwt.claims`.
 * - Lambda authorizer:     whatever the authorizer returned as `context` arrives in
 *                          `requestContext.authorizer.lambda`.
 *
 * By the time this runs the token has already been verified. Handlers never see
 * the raw token and never re-verify it.
 */
export function identityFrom(event: AuthorizedEvent): Identity {
  const authorizer = event.requestContext.authorizer;

  if ('jwt' in authorizer) {
    const claims = authorizer.jwt.claims;
    return {
      verifiedBy: 'api-gateway-jwt-authorizer',
      sub: String(claims.sub),
      username: String(claims.username),
      groups: parseGroups(claims['cognito:groups']),
      scope: claims.scope === undefined ? undefined : String(claims.scope),
      exp: Number(claims.exp),
    };
  }

  return { verifiedBy: 'lambda-authorizer', ...authorizer.lambda };
}

/**
 * Real-world quirk: the native JWT authorizer flattens array claims into a
 * string, so `"cognito:groups": ["admin", "editors"]` reaches your Lambda as
 * the string `"[admin editors]"`. The Lambda authorizer path keeps real arrays.
 */
export function parseGroups(value: unknown): string[] {
  if (Array.isArray(value)) return value.map(String);
  if (typeof value !== 'string') return [];
  return value
    .replace(/^\[|\]$/g, '')
    .split(/[\s,]+/)
    .filter(Boolean);
}
