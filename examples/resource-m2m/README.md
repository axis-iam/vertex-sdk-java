# Resource machine caller A → Spring resource B

This standalone Maven consumer uses staged `vertex-sdk-core` and `vertex-sdk-web` JARs. It starts independent
Spring caller and resource HTTP servers, obtains ES256 machine JWTs from the running IAM Server, and exercises
scope authorization and user-only routes. It never links SDK source or signs its own integration tokens.

Prepare a dedicated local fixture using the backend fixture producer. Set `RESOURCE_M2M_FIXTURE` to its protected
JSON file, then execute `python3 scripts/verify-resource-m2m-consumers.py` from the Java SDK checkout through the
coordination task's validation contract. Credentials remain local; no token is printed. Maven resolves the SDK
only from the candidate repository and uses Java 17 bytecode. No artifact is published.

The resource opts into machine authentication and composes `AccessTokenVerifier`, `IamJwtAuthenticationConverter`,
`@RequirePerm(..., allowMachine = true)` and `IamBearerAuthenticationEntryPoint`. Machine scope checks never invoke
the user role resolver. Configure trusted issuer and resource audience from the resource's SDK Config export;
do not obtain those expected values from an incoming token.
