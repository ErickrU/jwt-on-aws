import type { APIGatewayProxyEventV2, APIGatewayProxyResultV2 } from 'aws-lambda';
import { json } from '../lib/http';

/** GET /public — no authorizer attached, so anyone can call it. */
export const handler = async (event: APIGatewayProxyEventV2): Promise<APIGatewayProxyResultV2> =>
  json(200, {
    message: 'This route has no authorizer. Anyone can call it.',
    path: event.rawPath,
    tryNext: 'GET /me with and without "Authorization: Bearer <access token>"',
  });
