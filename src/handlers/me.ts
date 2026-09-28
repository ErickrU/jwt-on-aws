import type { APIGatewayProxyResultV2 } from 'aws-lambda';
import { json } from '../lib/http';
import { identityFrom, type AuthorizedEvent } from '../lib/identity';

/**
 * GET /me (native JWT authorizer) and GET /custom/me (Lambda authorizer).
 *
 * Same function behind both routes: it only runs if an authorizer already
 * accepted the token, so all it does is read the verified identity.
 */
export const handler = async (event: AuthorizedEvent): Promise<APIGatewayProxyResultV2> => {
  const identity = identityFrom(event);

  return json(200, {
    message: `Hello, ${identity.username}`,
    identity,
    tokenExpiresAt: new Date(identity.exp * 1000).toISOString(),
    howYouGotHere:
      identity.verifiedBy === 'api-gateway-jwt-authorizer'
        ? 'API Gateway verified the JWT (signature, iss, aud/client_id, exp, scope) before invoking this function'
        : 'Our Lambda authorizer (src/authorizer/index.ts) verified the JWT with aws-jwt-verify and forwarded this context',
    // Included so you can see the raw shape each authorizer type produces.
    rawAuthorizerContext: event.requestContext.authorizer,
  });
};
