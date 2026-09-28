import type {
  APIGatewayProxyEventV2WithJWTAuthorizer,
  APIGatewayProxyEventV2WithLambdaAuthorizer,
  APIGatewayProxyStructuredResultV2,
} from 'aws-lambda';
import { describe, expect, it } from 'vitest';
import { handler as adminHandler } from '../src/handlers/admin';
import { handler as meHandler } from '../src/handlers/me';
import { handler as publicHandler } from '../src/handlers/public';
import { identityFrom, parseGroups, type AuthContext } from '../src/lib/identity';

const exp = 1_900_000_000;

/** What API Gateway sends after its native JWT authorizer accepted a token. */
function jwtAuthorizedEvent(claims: Record<string, string | number | boolean | string[]>) {
  return {
    version: '2.0',
    routeKey: 'GET /me',
    rawPath: '/me',
    requestContext: {
      authorizer: {
        principalId: '',
        integrationLatency: 0,
        jwt: { claims, scopes: ['aws.cognito.signin.user.admin'] },
      },
    },
  } as unknown as APIGatewayProxyEventV2WithJWTAuthorizer;
}

/** What API Gateway sends after our Lambda authorizer returned { isAuthorized: true, context }. */
function lambdaAuthorizedEvent(context: AuthContext) {
  return {
    version: '2.0',
    routeKey: 'GET /custom/me',
    rawPath: '/custom/me',
    requestContext: { authorizer: { lambda: context } },
  } as unknown as APIGatewayProxyEventV2WithLambdaAuthorizer<AuthContext>;
}

function body(result: unknown): Record<string, unknown> {
  return JSON.parse((result as APIGatewayProxyStructuredResultV2).body ?? '{}');
}

describe('parseGroups', () => {
  it('parses the stringified array the native JWT authorizer produces', () => {
    expect(parseGroups('[admin]')).toEqual(['admin']);
    expect(parseGroups('[admin editors]')).toEqual(['admin', 'editors']);
  });

  it('passes real arrays through and treats anything else as no groups', () => {
    expect(parseGroups(['admin'])).toEqual(['admin']);
    expect(parseGroups(undefined)).toEqual([]);
    expect(parseGroups('')).toEqual([]);
    expect(parseGroups(42)).toEqual([]);
  });
});

describe('identityFrom', () => {
  const claims = {
    sub: 'sub-1',
    username: 'alice',
    'cognito:groups': '[admin]',
    scope: 'aws.cognito.signin.user.admin',
    exp,
  };

  it('normalizes claims from the native JWT authorizer', () => {
    expect(identityFrom(jwtAuthorizedEvent(claims))).toEqual({
      verifiedBy: 'api-gateway-jwt-authorizer',
      sub: 'sub-1',
      username: 'alice',
      groups: ['admin'],
      scope: 'aws.cognito.signin.user.admin',
      exp,
    });
  });

  it('normalizes context from the Lambda authorizer', () => {
    const context: AuthContext = { sub: 'sub-1', username: 'alice', groups: ['admin'], exp };
    expect(identityFrom(lambdaAuthorizedEvent(context))).toEqual({ verifiedBy: 'lambda-authorizer', ...context });
  });
});

describe('handlers', () => {
  it('GET /public answers without any identity', async () => {
    const result = await publicHandler({ rawPath: '/public' } as never);
    expect((result as APIGatewayProxyStructuredResultV2).statusCode).toBe(200);
  });

  it('GET /me greets the verified user', async () => {
    const result = await meHandler(jwtAuthorizedEvent({ sub: 's', username: 'alice', exp }));
    expect((result as APIGatewayProxyStructuredResultV2).statusCode).toBe(200);
    expect(body(result)).toMatchObject({ message: 'Hello, alice' });
  });

  it('GET /admin returns 403 for an authenticated user outside the admin group', async () => {
    const result = await adminHandler(jwtAuthorizedEvent({ sub: 's', username: 'bob', exp }));
    expect((result as APIGatewayProxyStructuredResultV2).statusCode).toBe(403);
    expect(body(result)).toMatchObject({ error: 'Forbidden', groups: [] });
  });

  it('GET /admin returns 200 for admins, whichever authorizer verified the token', async () => {
    const viaNative = await adminHandler(
      jwtAuthorizedEvent({ sub: 's', username: 'alice', 'cognito:groups': '[admin]', exp }),
    );
    const viaLambda = await adminHandler(
      lambdaAuthorizedEvent({ sub: 's', username: 'alice', groups: ['admin'], exp }),
    );
    expect((viaNative as APIGatewayProxyStructuredResultV2).statusCode).toBe(200);
    expect((viaLambda as APIGatewayProxyStructuredResultV2).statusCode).toBe(200);
  });
});
