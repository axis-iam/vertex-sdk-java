# Axis Vertex Java SDK

Spring Boot integration for Axis Vertex. The SDK verifies Axis Vertex-issued JWTs, resolves role-based permissions at runtime, and exposes type-safe permission checks through Spring Security.

## Opaque resource access tokens

JWT remains the default. Before switching issuance, set `iam.sdk.accepted-token-formats=JWT,OPAQUE`,
`iam.sdk.issuer`, `iam.sdk.resource-audience`, `iam.sdk.introspection-endpoint` (trusted issuer's `/oauth2/introspect`),
`iam.sdk.introspection-client-id` and `iam.sdk.introspection-client-secret` on the resource server.
The introspecting confidential WEB/M2M Client must have explicit verification permission in the same Application.
Keep secrets in server configuration; public Clients never use these credentials.

Inject `ResourceAccessTokenAuthenticationManager manager` and use
`oauth2ResourceServer(resource -> resource.authenticationManagerResolver(request -> manager))`, as shown in
`examples/resource-m2m`. This supports typed user/machine authentication without manufacturing a JWT for Opaque.
Set `iam.sdk.allow-machine-tokens=true` for application resource machine callers. Each Opaque request confirms
current IAM state with zero positive/negative cache, no retry, stale result or JWT fallback. Invalid/inactive tokens
produce 401, insufficient scope 403, and unavailable introspection 503. Deploy verification before JWT→Opaque→JWT
issuance changes; retain JWT acceptance until old JWTs expire. Existing Opaque tokens retain their revocation/lifetime
rules when issuance returns to JWT. ID tokens and management tokens remain JWT. Local Maven candidate consumption
is distinct from public publication; `--consume-only` requires an existing candidate repository and fixture and
does not build the SDK. Follow the verifier's explicit artifact-input requirements for the selected candidate.

## Permission manifest synchronization

Permission publication is explicit and server-only. Use `PermissionManifestClient` or the Gradle
`iamUploadPermissions` task for structured validate/upsert. Runtime Spring auto-configuration never
publishes permissions on application startup. Local code generation is manifest-first and performs no network call.

## Application Client Contract

Create one business Application for your product, then create the ApplicationClients it needs:

- Browser/native frontends use `SPA`/`NATIVE` public clients. They have no secret and must not be used by this Java server SDK.
- Spring Boot resource servers use a confidential server client. Explicit manifest CI/deployment commands use an M2M client whose persisted allowlist contains `permissions:sync` and request only that exact scope.
- Interactive Java WEB applications can explicitly add the optional `vertex-sdk-web` module for Hosted or custom login, S256 PKCE, OIDC and server sessions. See [the module guide](vertex-sdk-web/README.md) for the local candidate and supported integration. The core Bearer integration remains independent.
- `iam.sdk.client-id` is `ApplicationClient.clientId`.
- `iam.sdk.resource-audience` is `Application.resourceAudience` from the Application SDK Config; it is required for the SDK-owned JWT decoder and is never inferred from `client-id`.
- `iam.sdk.client-secret` is the secret for that WEB/M2M confidential ApplicationClient.
- `applicationId` is derived server-side from verified IAM tokens, for example token `app_id`, and is not a public signup/SMS/passwordless configuration value. Public end-user auth context uses OAuth `client_id`.

## Quick Start

### 1. Add dependency

```kotlin
implementation("com.chaosguide.iam:vertex-sdk-core:0.1.0")
```

For tests:

```kotlin
testImplementation("com.chaosguide.iam:vertex-sdk-test:0.1.0")
```

### 2. Configure

```yaml
iam:
  sdk:
    endpoint: https://iam.example.com
    client-id: iam_web_or_m2m_client_id
    resource-audience: api://your-business-api
    client-secret: ${IAM_CLIENT_SECRET}
    permission-cache-ttl: PT5M
    user-profile-cache-ttl: PT1M
```

`iam.sdk.endpoint` controls the network-backed auto-configuration. If it is absent, adding the SDK dependency does not create `IamClient`, `JwtDecoder`, or permission resolver beans.

The SDK derives:

- issuer: `https://iam.example.com`
- JWKS: `https://iam.example.com/oauth2/jwks`
- runtime permission resolve: `POST https://iam.example.com/open/v1/permissions:resolve`

Use Axis Vertex access tokens issued to your React SPA or other connected application. Do not configure this backend with the SPA public client; the Spring Boot API uses its own `WEB` or `M2M` confidential ApplicationClient under the same business Application.

Copy `resourceAudience` from the Application SDK Config into `iam.sdk.resource-audience`.
The SDK-owned decoder accepts only ES256/RS256 signatures from JWKS, checks the normalized endpoint
as issuer, requires the configured resource audience in `aud`, and preserves Spring Security's default
expiration/not-before checks. Existing endpoint configurations must add this explicit property;
missing or blank values fail at startup. Custom `JwtDecoder` beans still override SDK decoder creation
and own their verification policy; custom `PermissionResolver` beans remain supported.

### 3. Enable and use

```java
@SpringBootApplication
@EnableIamSecurity
public class MyApplication {

}
```

```java
public enum MyAppPermissions implements PermissionDefinition {
    ORDERS_READ("orders", "read"),
    ORDERS_CREATE("orders", "create");

    private final PermissionKey key;

    MyAppPermissions(String resource, String action) {
        this.key = new PermissionKey(resource, action);
    }

    @Override
    public PermissionKey key() {
        return key;
    }
}
```

```java
@RestController
class OrderController {

    @RequirePerm(value = MyAppPermissions.class, name = "ORDERS_READ")
    @GetMapping("/orders")
    List<Order> list() {
        return orderService.findAll();
    }

    @GetMapping("/me")
    Map<String, Object> me(@CurrentIamUser IamCurrentUser user) {
        return Map.of("userId", user.subject(), "permissions", user.permissions());
    }
}
```

High-risk routes can require MFA step-up and reject admin impersonation tokens:

```java
@RestController
class BillingController {

    @RequireStepUp(acr = "urn:iam:acr:mfa")
    @RequireNoImpersonation
    @PostMapping("/billing/payouts")
    Payout approvePayout(@RequestBody PayoutRequest request) {
        return billingService.approve(request);
    }
}
```

Minimal production integration:

1. React SPA uses `@axis-iam/vertex-react` with the SPA public `clientId`, Authorization Code + PKCE, and no secret.
2. Axis Vertex serves the hosted login page and issues Axis Vertex tokens.
3. React `PermissionGate` / `usePermission` work from resolved permissions.
4. The SPA calls this Spring Boot API with `Authorization: Bearer <access_token>`.
5. Spring Security validates the JWT through `/oauth2/jwks`, resolves permissions through IAM, and `@RequirePerm` enforces `orders:read`.

See the runnable paired Spring Boot runbook in [`examples/spring-boot-demo/`](./examples/spring-boot-demo/).

## Runtime Contract

JWT access tokens carry identity and roles, not final permissions. `IamJwtAuthenticationConverter` uses only a nonblank string `app_id` as Application context and rejects authentication if it is missing, blank, or malformed, even without roles. It never falls back to `aud` or `client-id`. `aud` identifies the resource audience, while `app_id` is the internal Application UUID. The resolver receives `app_id` and `roles`; the default `HttpPermissionResolver` calls `POST /open/v1/permissions:resolve` with the configured ApplicationClient `clientId`, caches the resolved permission set locally, and adds each permission as a Spring Security authority.

Permission publication is explicit and server-only. CI/deployment uses the structured manifest client or Gradle upload
task with an exact `permissions:sync` token; runtime startup never mutates permission state.

The Gradle `iamGeneratePermissions` task reads only `iam-permission-manifest.json`, validates it with the same
NFC/key rules, and generates the typed enum locally with zero network access. It never scans classes, JARs,
packages, annotations, or source. `iamUploadPermissions` is the separate server-only validate/upsert path.
Configure the local output plus separate issuer/Portal publication inputs:

```kotlin
iam {
    endpoint.set("https://iam.example.com")
    portalApiEndpoint.set("https://portal.example.com")
    clientId.set(providers.environmentVariable("IAM_M2M_CLIENT_ID"))
    clientSecret.set(providers.environmentVariable("IAM_M2M_CLIENT_SECRET"))
    manifestFile.set(layout.projectDirectory.file("iam-permission-manifest.json"))
    packageName.set("com.example.security")
    className.set("MyAppPermissions")
    idempotencyKey.set(providers.environmentVariable("IAM_IDEMPOTENCY_KEY"))
}
```

Run `./gradlew iamGeneratePermissions` during the local build, then use the generated enum in `@RequirePerm`.
The input file contains exactly `manifestId`, `revision`, and structured `permissions` declarations.
`iamUploadPermissions` uses the V2 client, JCS/NFC preflight, exact-scope token, shared retry budget, and strict
response parser. Remote snapshot-to-source generation is not exposed; generation is manifest-first.

## Portal Open API M2M Client

Portal Open API management calls use a separate server-side client. Use `PortalOpenApiClient` only from a backend service, CLI, or background job that can keep an `M2M` confidential ApplicationClient secret private. Do not use this API from browser, mobile, SPA, or React code.

```java
import com.chaosguide.iam.vertex.portal.PortalOpenApiClient;
import com.chaosguide.iam.vertex.portal.PortalOpenApiClientConfig;
import com.fasterxml.jackson.databind.JsonNode;
import java.util.Map;

PortalOpenApiClient portal = new PortalOpenApiClient(
        PortalOpenApiClientConfig.builder()
                .issuer("https://iam.example.com")          // iam-server for /oauth2/token
                .portalEndpoint("https://portal.example.com") // iam-portal for /open/v1/**
                .clientId(System.getenv("IAM_M2M_CLIENT_ID"))
                .clientSecret(System.getenv("IAM_M2M_CLIENT_SECRET"))
                .build());

JsonNode apps = portal.get("/open/v1/apps", JsonNode.class);
JsonNode created = portal.post("/open/v1/apps", Map.of("name", "Demo"), JsonNode.class);
```

`PortalOpenApiClient` requests OAuth2 `client_credentials` tokens from `{issuer}/oauth2/token` using HTTP Basic auth and an explicit scope:

- `portal:openapi:read` for `GET`
- `portal:openapi:write` for `POST`, `PUT`, `PATCH`, and `DELETE`

Read and write machine tokens are cached separately using `expires_in` minus a 30 second skew by default. A read token is never used for writes, and no-scope token requests are rejected locally. Portal resource requests are restricted to `/open/v1/**` and send only `Authorization: Bearer <machine_token>` for auth. They do not send Basic auth, `X-IAM-Client-Id`, `X-Application-Id`, or `X-App-Key`.

### Server Registration Grant Management

Registration Grant helpers are server-only and require the exact `registration_grants:read`, `registration_grants:write`, and `registration_grants:redemptions:read` M2M scopes.

```java
CreatedRegistrationGrant created = portal.createRegistrationGrant(new CreateRegistrationGrantRequest(
        CreateRegistrationGrantType.EMAIL_LINK, null, null, "example.test", null, null), createKey);
if (!created.secretAlreadyIssued()) {
    // Present registrationInvitationUrl() once through your protected management UI.
    // Never log or persist the URL, token, or access code.
}
RegistrationGrantDelivery delivery = portal.deliverRegistrationGrant(created.grant().id(),
        new RegistrationGrantDeliveryRequest("member@example.test", "en",
                RegistrationGrantDeliveryRequest.Variant.LINK), deliveryKey);
RegistrationGrantDelivery status = portal.getRegistrationGrantDelivery(created.grant().id(), delivery.id());
CreatedRegistrationGrant rotated = portal.rotateRegistrationGrant(
        created.grant().id(), created.grant().version(), rotationKey);
```

Supply a stable, nonblank `Idempotency-Key` (at most 200 characters, no control characters)
for each create, delivery, or rotation command. Reuse it only to recover the same command;
the SDK does not automatically retry mutations. A replay sets `secretAlreadyIssued` and returns
no URL, token, or access code. Rotation uses the last observed grant version. `LINK` delivers
an `EMAIL_LINK` grant and `CODE` delivers an `ACCESS_CODE` grant. Delivery/status responses
contain no invitation credentials. Sending and opening an invitation do not consume a registration use.

## Current User And Profile

Use request-local context for audit actor fields and authorization-adjacent decisions. This path does not call IAM:

```java
@GetMapping("/audit-preview")
Map<String, Object> preview(@CurrentIamUser IamCurrentUser user) {
    return Map.of(
            "actorUserId", user.subject(),
            "appId", user.applicationId(),
            "sessionId", user.sessionId(),
            "permissions", user.permissions());
}
```

For fresher display/profile data, call IAM explicitly:

```java
UserProfileResponse profile = userProfileService.getCurrentProfile();
UserProfileResponse fresh = userProfileService.getCurrentProfile(CachePolicy.BYPASS);
```

`IamUserProfileService` calls `GET /api/v1/auth/me/profile` with the current bearer token and uses a short local cache. Do not use cached profile data as the authorization source.

Account-center and Organization onboarding helpers use the current user's bearer token, never the SDK client secret:

```java
String accessToken = IamContext.currentAccessToken().orElseThrow();

UserProfileResponse profile = iamClient.getAccountProfile(accessToken);
AccountSecuritySummaryResponse security = iamClient.getAccountSecuritySummary(accessToken);
iamClient.changePassword(accessToken, new PasswordChangeRequest("old", "new"));
List<SessionView> sessions = iamClient.listAccountSessions(accessToken);
iamClient.revokeOtherAccountSessions(accessToken);
List<AccountOrganizationResponse> organizations = iamClient.listAccountOrganizations(accessToken);
OrganizationSwitchResponse switched = iamClient.switchAccountOrganization(accessToken, "org_123");
AccountPermissionSummaryResponse permissions =
        iamClient.getAccountPermissionSummary(accessToken, "org_123");
PermissionCheckResponse allowed =
        iamClient.checkAccountPermission(accessToken, new PermissionCheckRequest("orders:read", "org_123"));
```

Organization switch returns a refresh/reauth continuation such as `REFRESH_OR_REAUTHENTICATE_WITH_ORGANIZATION`; the SDK does not mutate JWT `org_id` claims locally.

Email verification send/verify and password forgot/reset helpers are public connected-app helpers. They use the configured ApplicationClient `clientId` and do not send the SDK client secret. Current-user permission summary/check calls use `/api/v1/auth/me/permissions*`; wildcard behavior is owned by IAM.

Public Organization invitation preview is unauthenticated. Accept can be called without a bearer token and may return `LOGIN_REQUIRED` / `LOGIN_OR_REGISTER_THEN_RETRY_ACCEPT`:

```java
PublicOrganizationInvitationPreviewResponse preview =
        iamClient.previewOrganizationInvitation(invitationTokenFromUrl);
PublicOrganizationInvitationAcceptResponse accepted =
        iamClient.acceptOrganizationInvitation(invitationTokenFromUrl, accessTokenOrNull);
```

Do not persist raw invitation tokens in durable state. Keep them URL/request scoped.

`UserProfileResponse` mirrors the current `/api/v1/auth/me/profile` response; it exposes `userId()` and nullable profile fields, not `id()`, `roles()` or `metadata()`. Roles and permissions are available from `getAccountPermissionSummary`. Profile data is not an authorization source; runtime authorization continues to use verified JWT identity and resolved permissions.

## Signup Boundary

The Java SDK does not expose an end-user signup client. Customer applications that provide their own registration UI should call IAM server `POST /api/v1/auth/signup` with JSON body fields such as `email`, `password`, and `client_id`, where `client_id` is the public `ApplicationClient.clientId` for that registration surface. Do not send or expose internal application identifiers to end users.

Do not use the IAM Developer Portal registration endpoint from SDK code. `POST /portal/v1/auth/register` is only for IAM's own Developer Portal onboarding and creates platform developer/workspace state, not generic customer application users.

## Configuration Reference

| Property | Default | Description |
| --- | --- | --- |
| `iam.sdk.endpoint` | none | IAM server base URL. Enables network-backed SDK beans. |
| `iam.sdk.client-id` | none | `ApplicationClient.clientId` for a WEB/M2M confidential client used by this backend. |
| `iam.sdk.resource-audience` | none | Application SDK Config `resourceAudience`; required when the SDK creates the network JWT decoder. Validates access-token `aud`, independently of `client-id`. |
| `iam.sdk.client-secret` | none | Secret for the confidential server client; never sent to Portal. |
| `iam.sdk.permission-cache-ttl` | `PT5M` | Local role-set permission cache TTL. |
| `iam.sdk.permission-cache-max-size` | `10000` | Max Caffeine cache entries. |
| `iam.sdk.user-profile-cache-enabled` | `true` | Enables cache for explicit current-user profile lookups. |
| `iam.sdk.user-profile-cache-ttl` | `PT1M` | Local `/api/v1/auth/me/profile` profile cache TTL. |
| `iam.sdk.user-profile-cache-max-size` | `10000` | Max profile cache entries. |
| `iam.sdk.fail-mode` | `CLOSE` | On resolve failure, `CLOSE` fails the request; `OPEN` returns no permissions. |
| `iam.sdk.http-timeout` | `PT10S` | IAM HTTP connect/read/write timeout. |

## Tests

## Server Authorization Management

`PortalOpenApiClient` exposes typed Role, Permission, role-permission, and user-role helpers for confidential M2M applications. Read credentials from external configuration, grant only the corresponding exact `roles:*`, `permissions:*`, `role_permissions:*`, or `user_roles:*` scopes, retain returned quoted ETags, and pass them to update/delete/replace calls.

```java
OpenRole role = client.createRole(new CreateOpenRoleRequest("support", "Support", null), requestId);
role = client.updateRole(role.id(), new UpdateOpenRoleRequest(null, "Support agents", null), role.etag());
```

`vertex-sdk-test` provides:

- `@IamTestSecurity` to inject a test `SecurityContext` with roles and permissions.
- `MockPermissionResolver` for unit tests.
- `IamMockWebServer` for integration tests that need JWKS, token issuing, permission resolve, list, and upsert endpoints.

## Publishing

```bash
./gradlew publishToMavenLocal
```

Published modules:

- `com.chaosguide.iam:vertex-sdk-core`
- `com.chaosguide.iam:vertex-gradle-plugin`
- `com.chaosguide.iam:vertex-sdk-test`

Maven Central and GitHub Packages repository blocks are prepared in `buildSrc/src/main/kotlin/iam-publish.gradle.kts`, but credentials must be supplied outside the repository.

## Safe current-user context

Call `client.getCurrentUser(accessToken)` explicitly with a user bearer to read
`GET /api/v1/auth/me`. This API returns identity and `authenticationContext`,
including Application/client/session bindings, nullable Workspace/Organization,
selection requirement, authentication time/methods, assurance and impersonation.
Null email, an unselected Workspace and empty method lists are valid. Missing
required bindings, omitted nullable fields and malformed context are errors.
Metadata is display data, never an authorization source. This call sends only
the bearer, without a client secret, and does not decode token bytes or alter
request-local JWT verification. HTTP 401/403/dependency failures propagate as
errors; no anonymous or empty-user success is synthesized.

The existing profile methods continue to read `/api/v1/auth/me/profile`; use the
new current-user method for the explicit safe authentication context. The optional
Web module composes the separate server-session/transaction integration.

Current-account logout revokes the authenticated OAuth token/session using only the Access Token. No Direct refresh-token body or Direct login/refresh fallback is supported.

## Headless Account Security

Typed current-user identifier, login-method, identity-operation and MFA-operation APIs are
available through the existing public client. See [the headless operation guide](docs/account-security.md)
for the full method/route map, explicit proof execution, one-time material delivery, typed errors,
idempotent creation and lost-response recovery. These are not M2M administration or browser OAuth helpers.

The headless account-security guide also covers authenticated identifier-management capabilities
and the nullable, adapter-returned LINK target presentation; neither triggers browser orchestration.

The account-security guide includes the typed live recovery-code remainder read (not generation-time count).
## Application resource machine JWTs

An `APPLICATION_RESOURCE` M2M client belongs immutably to one Application. Grant it existing Permission keys
independently of user roles, then use `ClientCredentialsTokenClient(issuer, clientId, secret, Set.of("orders:read"))`
from trusted server code. `requestToken()` requests explicit exact scopes from the real OAuth token endpoint;
send its `accessToken()` as Bearer to the intended resource and never log it. No refresh or target override is supported.

Resource B sets `iam.sdk.endpoint`, trusted `iam.sdk.issuer`, `iam.sdk.resource-audience`, and explicitly
`iam.sdk.allow-machine-tokens=true`. Machine JWTs require ES256, exact machine claims, 300 second lifetime and
30 seconds of clock skew. `IamContext.currentMachine()` is separate from user context. Protect typed permission
routes with `@RequirePerm(value = AppPermissions.class, name = "READ", allowMachine = true)`; machine scopes
are checked exactly without invoking `PermissionResolver`. User-only argument resolvers and default permission
guards reject machines. These JWT settings do not enable Opaque verification; for Opaque or mixed-format resource
APIs, explicitly configure the introspection verifier described in “Opaque resource access tokens” above.

When configuring Spring Security, call `new IamBearerAuthenticationEntryPoint().configure(http)` on the same
`HttpSecurity` used for the JWT resource server. This also installs the bearer failure handler required to translate
unavailable trusted keys into 503; Spring's default handler rethrows service failures. Invalid tokens remain 401,
and scope/user-only rejections remain 403. The standalone `examples/resource-m2m` Maven consumer demonstrates
real caller A → resource B HTTP with installed SDK JARs and a running IAM Server.
