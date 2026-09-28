import * as path from 'node:path';
import * as cdk from 'aws-cdk-lib/core';
import { Construct } from 'constructs';
import * as cognito from 'aws-cdk-lib/aws-cognito';
import * as lambda from 'aws-cdk-lib/aws-lambda';
import * as logs from 'aws-cdk-lib/aws-logs';
import { NodejsFunction } from 'aws-cdk-lib/aws-lambda-nodejs';
import { HttpApi, HttpMethod } from 'aws-cdk-lib/aws-apigatewayv2';
import {
  HttpJwtAuthorizer,
  HttpLambdaAuthorizer,
  HttpLambdaResponseType,
} from 'aws-cdk-lib/aws-apigatewayv2-authorizers';
import { HttpLambdaIntegration } from 'aws-cdk-lib/aws-apigatewayv2-integrations';

/**
 * Everything needed to see JWT authentication working end to end on AWS:
 *
 *   1. An issuer (Cognito User Pool) that signs tokens with RS256 and publishes
 *      its public keys as a JWKS.
 *   2. An HTTP API whose protected routes verify those tokens in two ways:
 *        - the native JWT authorizer (API Gateway verifies, zero code)
 *        - a Lambda authorizer (we verify in code with aws-jwt-verify)
 *   3. Lambda handlers that read the verified claims and make authorization
 *      decisions (for example: "is this user in the admin group?").
 */
export class JwtOnAwsStack extends cdk.Stack {
  constructor(scope: Construct, id: string, props?: cdk.StackProps) {
    super(scope, id, props);

    // ── 1. The issuer ────────────────────────────────────────────────────────
    // Cognito holds the private keys. Anyone can fetch the public keys from
    // {issuer}/.well-known/jwks.json and verify a token; only Cognito can mint one.
    const userPool = new cognito.UserPool(this, 'UserPool', {
      selfSignUpEnabled: false, // demo users are created by scripts/demo.ts through the admin API
      signInAliases: { username: true },
      signInCaseSensitive: false,
      accountRecovery: cognito.AccountRecovery.NONE, // no email/SMS setup needed for the demo
      deletionProtection: false,
      removalPolicy: cdk.RemovalPolicy.DESTROY, // `cdk destroy` removes the pool and its users
    });

    // The "audience" of our tokens. Access tokens carry it as `client_id`,
    // ID tokens as `aud`; API Gateway accepts either.
    const client = userPool.addClient('DemoClient', {
      authFlows: { userPassword: true }, // USER_PASSWORD_AUTH: the simplest flow for a CLI demo
      disableOAuth: true, // no hosted UI / redirect flows in this demo, so don't configure them
      generateSecret: false, // public client, so InitiateAuth needs no SECRET_HASH
      accessTokenValidity: cdk.Duration.minutes(15),
      idTokenValidity: cdk.Duration.minutes(15),
      refreshTokenValidity: cdk.Duration.days(1),
      preventUserExistenceErrors: true,
    });

    // Group membership is embedded in every token as the `cognito:groups` claim.
    // The handlers use it for authorization; the authorizers only authenticate.
    new cognito.CfnUserPoolGroup(this, 'AdminGroup', {
      userPoolId: userPool.userPoolId,
      groupName: 'admin',
      description: 'Members get "cognito:groups": ["admin"] in their tokens',
    });

    // Standard OIDC issuer URL. Both authorizers below trust exactly this issuer,
    // and both discover the signing keys from {issuer}/.well-known/jwks.json.
    const issuer = `https://cognito-idp.${this.region}.amazonaws.com/${userPool.userPoolId}`;

    // ── Lambda functions ─────────────────────────────────────────────────────
    const fn = (name: string, entry: string, environment: Record<string, string> = {}) =>
      new NodejsFunction(this, name, {
        entry: path.join(__dirname, '..', 'src', entry),
        handler: 'handler',
        runtime: lambda.Runtime.NODEJS_24_X,
        architecture: lambda.Architecture.ARM_64,
        memorySize: 256,
        timeout: cdk.Duration.seconds(10),
        environment,
        bundling: { minify: false, target: 'node24' }, // readable in the console
        logGroup: new logs.LogGroup(this, `${name}Logs`, {
          retention: logs.RetentionDays.ONE_WEEK,
          removalPolicy: cdk.RemovalPolicy.DESTROY,
        }),
      });

    const publicFn = fn('PublicFn', 'handlers/public.ts');
    const meFn = fn('MeFn', 'handlers/me.ts');
    const adminFn = fn('AdminFn', 'handlers/admin.ts');
    const authorizerFn = fn('JwtAuthorizerFn', 'authorizer/index.ts', {
      USER_POOL_ID: userPool.userPoolId,
      CLIENT_ID: client.userPoolClientId,
    });

    // ── 2a. Native JWT authorizer ────────────────────────────────────────────
    // API Gateway itself checks: signature (kid → JWKS), iss, aud/client_id,
    // exp, nbf, iat and, per route, scopes. Nothing to code, nothing to patch.
    const nativeJwt = new HttpJwtAuthorizer('NativeJwtAuthorizer', issuer, {
      jwtAudience: [client.userPoolClientId],
      identitySource: ['$request.header.Authorization'],
    });

    // ── 2b. Lambda authorizer ────────────────────────────────────────────────
    // The same checks, done by our code (src/authorizer/index.ts). Use this when
    // you need logic the native authorizer can't express: several issuers,
    // opaque tokens, token introspection, deny lists, custom claims rules...
    const customJwt = new HttpLambdaAuthorizer('CustomJwtAuthorizer', authorizerFn, {
      responseTypes: [HttpLambdaResponseType.SIMPLE], // { isAuthorized, context } instead of an IAM policy
      identitySource: ['$request.header.Authorization'], // missing header → 401 without invoking the function
      resultsCacheTtl: cdk.Duration.seconds(0), // verify on every call so the demo is deterministic (see README)
    });

    // ── 3. The API ───────────────────────────────────────────────────────────
    const api = new HttpApi(this, 'Api', { description: 'JWT on AWS demo' });

    // Cognito puts this scope in every access token it issues and never in an
    // ID token. Requiring it is how you make sure clients send access tokens.
    const requiresAccessToken = ['aws.cognito.signin.user.admin'];

    api.addRoutes({
      path: '/public',
      methods: [HttpMethod.GET],
      integration: new HttpLambdaIntegration('PublicIntegration', publicFn),
    });

    const meIntegration = new HttpLambdaIntegration('MeIntegration', meFn);

    api.addRoutes({
      path: '/me',
      methods: [HttpMethod.GET],
      integration: meIntegration,
      authorizer: nativeJwt,
      authorizationScopes: requiresAccessToken,
    });

    api.addRoutes({
      path: '/admin',
      methods: [HttpMethod.GET],
      integration: new HttpLambdaIntegration('AdminIntegration', adminFn),
      authorizer: nativeJwt,
      authorizationScopes: requiresAccessToken,
    });

    api.addRoutes({
      path: '/custom/me',
      methods: [HttpMethod.GET],
      integration: meIntegration,
      authorizer: customJwt,
    });

    // ── Outputs (read by scripts/demo.ts) ────────────────────────────────────
    new cdk.CfnOutput(this, 'ApiUrl', { value: api.apiEndpoint });
    new cdk.CfnOutput(this, 'Region', { value: this.region });
    new cdk.CfnOutput(this, 'UserPoolId', { value: userPool.userPoolId });
    new cdk.CfnOutput(this, 'UserPoolClientId', { value: client.userPoolClientId });
    new cdk.CfnOutput(this, 'Issuer', { value: issuer });
    new cdk.CfnOutput(this, 'JwksUrl', { value: `${issuer}/.well-known/jwks.json` });
    new cdk.CfnOutput(this, 'OpenIdConfiguration', {
      value: `${issuer}/.well-known/openid-configuration`,
    });
  }
}
