import type { APIGatewayProxyResultV2 } from 'aws-lambda';
import { json } from '../lib/http';
import { identityFrom, type AuthorizedEvent } from '../lib/identity';

/**
 * GET /admin — authentication happened in the authorizer; authorization happens here.
 *
 * A valid token proves who the caller is. Whether they may do something is a
 * separate decision, made from the claims. Here: membership in the "admin" group.
 */
export const handler = async (event: AuthorizedEvent): Promise<APIGatewayProxyResultV2> => {
  const identity = identityFrom(event);

  if (!identity.groups.includes('admin')) {
    // 403, not 401: the token is fine, this user just isn't allowed in.
    return json(403, {
      error: 'Forbidden',
      message: `${identity.username} is authenticated but not in the "admin" group`,
      groups: identity.groups,
    });
  }

  return json(200, {
    message: `Welcome to the admin area, ${identity.username}`,
    groups: identity.groups,
  });
};
