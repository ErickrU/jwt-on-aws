# JWT on AWS

A small, deployable, end-to-end example of JWT authentication on AWS.

- **Amazon Cognito** is the issuer: it signs tokens with RS256 and publishes its public keys as a JWKS.
- **API Gateway (HTTP API)** verifies the tokens, two ways:
  - the built-in **JWT authorizer** (API Gateway does the verification, zero code), and
  - a **Lambda authorizer** that does the same verification in code with [`aws-jwt-verify`](https://github.com/awslabs/aws-jwt-verify), so you can see exactly what "verify a JWT" means.
- **Lambda** handlers read the verified claims and make authorization decisions (group membership).
- A **demo script** creates users, logs in, decodes a token so you can see what's inside, forges one so you can see it rejected, and calls every route.
- **Offline tests** mint RS256 tokens with Node's `crypto` and run them through the authorizer, so you can see the verification logic work without deploying anything.

Everything is AWS CDK (TypeScript). `npm run deploy`, `npm run demo`, `npm run destroy`.

## What gets deployed

```mermaid
sequenceDiagram
    autonumber
    participant C as Client<br/>(npm run demo)
    participant Cog as Cognito User Pool<br/>(issuer)
    participant GW as API Gateway<br/>HTTP API
    participant Auth as Lambda authorizer<br/>(aws-jwt-verify)
    participant L as Lambda<br/>/me · /admin

    C->>Cog: InitiateAuth(username, password)
    Cog-->>C: access_token (JWT, RS256) + id_token + refresh_token

    Note over C,L: Route protected by the native JWT authorizer
    C->>GW: GET /me<br/>Authorization: Bearer <access_token>
    GW->>Cog: GET /.well-known/jwks.json (cached ≤ 2h)
    GW->>GW: verify signature (kid), iss, aud/client_id, exp, nbf, iat, scope
    GW->>L: invoke with requestContext.authorizer.jwt.claims
    L-->>C: 200 { identity }

    Note over C,L: Route protected by our Lambda authorizer
    C->>GW: GET /custom/me<br/>Authorization: Bearer <access_token>
    GW->>Auth: invoke authorizer (header present, else 401)
    Auth->>Cog: GET /.well-known/jwks.json (cached in the execution environment)
    Auth->>Auth: same checks, in code
    Auth-->>GW: { isAuthorized: true, context: { sub, username, groups } }
    GW->>L: invoke with requestContext.authorizer.lambda
    L-->>C: 200 { identity }
```

| Route            | Authorizer                    | Then                                                     |
| ---------------- | ----------------------------- | -------------------------------------------------------- |
| `GET /public`    | none                          | always 200                                               |
| `GET /me`        | native JWT authorizer         | returns the verified identity                            |
| `GET /admin`     | native JWT authorizer         | 200 only if `cognito:groups` contains `admin`, else 403  |
| `GET /custom/me` | Lambda authorizer (our code)  | returns the verified identity                            |

## How the JWT part works

A JWT is three base64url strings joined by dots: `header.payload.signature`.

```
eyJraWQiOiJhYmMxMjMiLCJhbGciOiJSUzI1NiJ9 . eyJzdWIiOiIzZjJmNGExZS0uLi4iLCJpc3MiOiJodHRwczovL2NvZ25pdG8taWRwLi4uIiwgLi4ufQ . Qx7vK1...
             header                                                  payload                                       signature
```

Decoded, a Cognito **access token** looks like this (the demo prints yours):

```jsonc
// header: which key to check the signature with
{ "kid": "abc123...", "alg": "RS256" }

// payload: the claims
{
  "sub": "3f2f4a1e-...",                                              // stable user id
  "iss": "https://cognito-idp.us-east-1.amazonaws.com/us-east-1_XXXX", // who signed it
  "client_id": "1a2b3c...",                                           // which app it was issued to (ID tokens use "aud")
  "token_use": "access",                                              // "access" or "id"
  "scope": "aws.cognito.signin.user.admin",
  "username": "alice",
  "cognito:groups": ["admin"],
  "iat": 1790000000,
  "exp": 1790000900,                                                  // 15 minutes later
  "jti": "..."
}
```

The signature is `RSASSA-PKCS1-v1_5 + SHA-256` over `header.payload`, made with a private key only Cognito has. The matching public key is published at

```
{issuer}/.well-known/jwks.json
```

as a **JWKS** (JSON Web Key Set): a list of public keys, each with a `kid`. To verify a token you:

1. read `kid` from the header and pick that key from the JWKS,
2. check the signature over `header.payload` with it (any edit to either part breaks it),
3. check the claims: `iss` is your issuer, `aud`/`client_id` is your app client, `exp` is in the future, `token_use`/`scope` say it's an access token.

Nothing in the payload is secret. Anyone can decode it. The signature is the only thing that proves Cognito produced it and nobody changed it since. That is why the demo can decode the token in a few lines, and why "bob edits his token to add the admin group" gets a 401.

### Access token vs ID token

Cognito hands back both. Send the **access token** to APIs; the **ID token** is for the client to learn who logged in.

| Claim        | Access token                     | ID token                 |
| ------------ | -------------------------------- | ------------------------ |
| `token_use`  | `access`                         | `id`                     |
| audience     | `client_id`                      | `aud`                    |
| `scope`      | `aws.cognito.signin.user.admin`  | absent                   |
| user info    | `username`, `cognito:groups`     | `email`, `name`, groups… |

The native JWT authorizer accepts either by default (it checks `aud`, and falls back to `client_id`). This project makes `/me` and `/admin` require the scope `aws.cognito.signin.user.admin`, which only access tokens carry, so an ID token gets a 401. The Lambda authorizer does the same with `tokenUse: "access"`.

## Two ways to verify a JWT on API Gateway

| | Native JWT authorizer | Lambda authorizer |
| --- | --- | --- |
| Where it's defined | [`lib/jwt-on-aws-stack.ts`](lib/jwt-on-aws-stack.ts) (`HttpJwtAuthorizer`) | [`src/authorizer/index.ts`](src/authorizer/index.ts) |
| Who verifies | API Gateway | your code (`aws-jwt-verify`) |
| Checks | `kid`, signature, `iss`, `aud`/`client_id`, `exp`, `nbf`, `iat`, route scopes | whatever you write; here the same set plus `token_use` |
| Works with | any OIDC issuer with a JWKS (Cognito, Auth0, Okta, Entra ID…) | anything: multiple issuers, opaque tokens, introspection, deny lists |
| Claims reach the backend as | `requestContext.authorizer.jwt.claims` (every value as a string, arrays included) | `requestContext.authorizer.lambda` (whatever you returned as `context`) |
| Invalid token | 401 | 403 (`isAuthorized: false`); missing header → 401 |
| Latency / cost | none extra | one Lambda invocation per uncached call |

Rule of thumb: start with the native authorizer. Reach for a Lambda authorizer when you need a rule it can't express.

## Deploy it

Prerequisites: Node.js 20+, an AWS account with credentials configured for the CLI, and the account/region [bootstrapped for CDK](https://docs.aws.amazon.com/cdk/v2/guide/bootstrapping.html) (`npm run bootstrap` does it once).

```bash
npm install
npm test            # offline: verifies the authorizer against locally minted tokens
npm run synth       # renders the CloudFormation template to cdk.out/
npm run bootstrap   # first time only, per account/region
npm run deploy      # creates the stack and writes cdk-outputs.json
```

The stack is named `JwtOnAws`. It creates a user pool, an app client, an `admin` group, four Lambda functions, one HTTP API with two authorizers, and their log groups (1 week retention). Everything is removed by `npm run destroy`.

## Try it

```bash
npm run demo
```

The script uses your AWS credentials to create two users in the pool (`alice` in the `admin` group, `bob` in none), logs both in with `USER_PASSWORD_AUTH`, prints alice's decoded token, and calls the API:

| Request | Token | Expected | Why |
| --- | --- | --- | --- |
| `GET /public` | none | 200 | no authorizer |
| `GET /me` | none | 401 | authorizer found no token |
| `GET /me` | alice's **ID** token | 401 | route requires an access-token scope |
| `GET /me` | `not.a.jwt` | 401 | can't even decode it |
| `GET /me` | alice | 200 | valid, signed by our pool, for our client |
| `GET /admin` | alice | 200 | `cognito:groups` contains `admin` |
| `GET /admin` | bob | 403 | authenticated, not authorized |
| `GET /admin` | bob's token with `cognito:groups: ["admin"]` edited in | 401 | signature no longer matches the payload |
| `GET /custom/me` | none | 401 | identity source missing, Lambda never runs |
| `GET /custom/me` | bob's edited token | 403 | our authorizer returned `isAuthorized: false` |
| `GET /custom/me` | alice | 200 | verified by our code |

It ends with a `curl` you can paste, and the JWKS URL so you can look at the public keys yourself.

By hand, with the AWS CLI:

```bash
# values from cdk-outputs.json
POOL=us-east-1_XXXXXXXXX  CLIENT=xxxxxxxxxxxxxxxxxxxxxxxxxx  API=https://xxxxxxxxxx.execute-api.us-east-1.amazonaws.com

aws cognito-idp admin-create-user --user-pool-id $POOL --username alice --message-action SUPPRESS
aws cognito-idp admin-set-user-password --user-pool-id $POOL --username alice --password 'Passw0rd!demo' --permanent
aws cognito-idp admin-add-user-to-group --user-pool-id $POOL --username alice --group-name admin

TOKEN=$(aws cognito-idp initiate-auth --client-id $CLIENT --auth-flow USER_PASSWORD_AUTH \
  --auth-parameters USERNAME=alice,PASSWORD='Passw0rd!demo' \
  --query AuthenticationResult.AccessToken --output text)

curl -s $API/me -H "Authorization: Bearer $TOKEN" | jq
curl -s $API/admin -H "Authorization: Bearer $TOKEN" | jq
curl -s -o /dev/null -w '%{http_code}\n' $API/me            # 401
```

## Things worth knowing (the parts that bite in real projects)

- **Array claims are flattened by the native authorizer.** `"cognito:groups": ["admin", "editors"]` reaches your Lambda as the string `"[admin editors]"`. See `parseGroups` in [`src/lib/identity.ts`](src/lib/identity.ts). The Lambda authorizer path keeps real arrays because you control the `context`.
- **401 vs 403.** 401: the token is missing or failed verification. 403: the token is fine but this caller may not do this. HTTP API turns a Lambda authorizer's `isAuthorized: false` into a 403, so with a Lambda authorizer a bad token is also a 403 unless the header was missing entirely (then 401, before your function runs).
- **Authorizer caching.** The Lambda authorizer here has `resultsCacheTtl` set to 0 so every request is verified, which keeps the demo honest. In production cache for a few minutes (the cache key is the `Authorization` header value) and accept that a token can outlive its `exp` by up to the TTL.
- **JWKS caching and key rotation.** API Gateway caches the public keys for up to two hours; `aws-jwt-verify` caches them in the execution environment. Rotating keys is safe because the old key stays in the JWKS for a while and tokens carry `kid`.
- **Revocation.** A JWT stays valid until `exp`, full stop. Keep access tokens short (this project: 15 minutes) and use the refresh token to get new ones. Cognito's `RevokeToken` kills the refresh token and makes Cognito's own endpoints reject the access tokens that came from it, but API Gateway only checks signature and claims, so an already-issued access token keeps working on your API until it expires. If you need instant revocation, that is a job for a Lambda authorizer with a deny list.
- **Don't put secrets in a JWT.** It is signed, not encrypted. Everything in the payload is readable by whoever holds the token.
- **The handlers never see the token.** By the time `/me` runs, an authorizer has already accepted it. Handlers read the identity from the request context and trust it; that trust boundary is API Gateway.
- **Cognito's `USER_PASSWORD_AUTH`** sends the password to Cognito over TLS. It is fine for a CLI demo; for browsers and apps prefer the SRP flow (`USER_SRP_AUTH`, what Amplify uses) or the Hosted UI with the authorization code flow.

## Project layout

```
bin/jwt-on-aws.ts            CDK app entry point
lib/jwt-on-aws-stack.ts      the whole stack: Cognito, authorizers, routes, Lambdas, outputs
src/authorizer/index.ts      Lambda authorizer: JWT verification in code (aws-jwt-verify)
src/handlers/public.ts       GET /public
src/handlers/me.ts           GET /me and GET /custom/me: read the verified identity
src/handlers/admin.ts        GET /admin: authorization from the cognito:groups claim
src/lib/identity.ts          normalizes both authorizer shapes; parseGroups() for the flattened-array quirk
src/lib/http.ts              JSON response helper
scripts/demo.ts              users, login, decode, forge, call every route
test/helpers/fake-issuer.ts  offline "Cognito": RSA key pair, RS256 signing, JWKS
test/authorizer.test.ts      valid / edited / rogue-key / expired / wrong client / wrong pool / ID token
test/handlers.test.ts        parseGroups, identityFrom, handlers
```

## Cost and cleanup

At demo volume this sits inside the free tiers of Cognito (Essentials plan, 10k monthly active users), Lambda and API Gateway, and CloudWatch Logs retention is one week. When you're done:

```bash
npm run destroy
```

That removes the user pool (and its users), the API, the functions and the log groups.

## License

MIT
