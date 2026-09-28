import type { APIGatewayProxyStructuredResultV2 } from 'aws-lambda';

/** Small helper so every handler returns the same JSON shape. */
export function json(statusCode: number, body: unknown): APIGatewayProxyStructuredResultV2 {
  return {
    statusCode,
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(body, null, 2),
  };
}
