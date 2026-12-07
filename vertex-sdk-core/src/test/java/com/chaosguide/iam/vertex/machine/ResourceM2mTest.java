package com.chaosguide.iam.vertex.machine;

import com.chaosguide.iam.vertex.IamSecurityProperties;
import com.chaosguide.iam.vertex.context.IamContext;
import com.chaosguide.iam.vertex.jwt.IamJwtAuthenticationConverter;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.ECDSASigner;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import okhttp3.mockwebserver.Dispatcher;
import okhttp3.mockwebserver.MockResponse;
import okhttp3.mockwebserver.MockWebServer;
import okhttp3.mockwebserver.RecordedRequest;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.jwt.JwtException;
import org.springframework.security.authentication.AuthenticationServiceException;
import org.springframework.security.oauth2.server.resource.InvalidBearerTokenException;
import org.springframework.security.oauth2.server.resource.authentication.BearerTokenAuthenticationToken;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.io.IOException;
import java.time.Instant;
import java.util.Date;
import java.util.List;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class ResourceM2mTest {
    private final MockWebServer server = new MockWebServer();
    private ECKey key;
    private String issuer;

    @Test
    void opaqueChecksEveryRequestAndSeparatesInactiveDependencyAndRecovery() throws Exception {
        var calls = new AtomicInteger();
        var response = new AtomicReference<>("active");
        long issued = Instant.now().getEpochSecond() - 1;
        var claims = new LinkedHashMap<String, Object>(Map.of(
                "active", true, "iss", issuer, "aud", List.of("api://orders"),
                "sub", "client:caller", "client_id", "caller", "azp", "caller",
                "app_id", "019b1a10-a101-7000-8000-000000000001", "jti", "opaque-test", "iat", issued,
                "exp", issued + 300));
        claims.putAll(Map.of("token_use", "machine", "grant_type", "client_credentials", "scope", "orders:read", "scp", List.of("orders:read")));
        server.setDispatcher(new Dispatcher() {
            @Override
            public MockResponse dispatch(RecordedRequest request) {
                if (!"/oauth2/introspect".equals(request.getPath())) return new MockResponse().setResponseCode(500);
                calls.incrementAndGet();
                assertThat(request.getHeader("Authorization").startsWith("Basic ")).isTrue();
                assertThat(request.getHeader("Cache-Control")).isEqualTo("no-store");
                if (response.get().equals("unavailable")) return new MockResponse().setResponseCode(503);
                try {
                    return new MockResponse().setHeader("Content-Type", "application/json").setBody(response.get().equals("active")
                            ? new ObjectMapper().writeValueAsString(claims) : "{\"active\":false}");
                } catch (IOException failure) { throw new IllegalStateException(failure); }
            }
        });
        var properties = new IamSecurityProperties();
        properties.setAllowMachineTokens(true);
        var converter = new IamJwtAuthenticationConverter((app, roles) -> { throw new IllegalStateException("Machine resolver invoked"); }, properties);
        var manager = new ResourceAccessTokenAuthenticationManager(new AccessTokenVerifier(issuer, issuer + "/oauth2/jwks", "api://orders", true),
                converter, issuer, "api://orders", Set.of("JWT", "OPAQUE"), issuer + "/oauth2/introspect", "resource", "test-secret");
        var bearer = new BearerTokenAuthenticationToken("av_at_v1_" + "a".repeat(43));
        for (int request = 0; request < 2; request++) {
            SecurityContextHolder.getContext().setAuthentication(manager.authenticate(bearer));
            assertThat(IamContext.currentMachine()).isPresent();
            assertThat(IamContext.currentUserOptional()).isEmpty();
        }
        assertThat(calls).hasValue(2);
        response.set("inactive");
        assertThatThrownBy(() -> manager.authenticate(bearer)).isInstanceOf(InvalidBearerTokenException.class);
        response.set("unavailable");
        assertThatThrownBy(() -> manager.authenticate(bearer)).isInstanceOf(AuthenticationServiceException.class);
        response.set("active");
        assertThat(manager.authenticate(bearer).isAuthenticated()).isTrue();
        claims.put("scope", "orders:*");
        assertThatThrownBy(() -> manager.authenticate(bearer)).isInstanceOf(InvalidBearerTokenException.class);
        assertThat(calls).hasValue(6);
        assertThatThrownBy(() -> manager.authenticate(new BearerTokenAuthenticationToken("invalid.jwt.signature"))).isInstanceOf(InvalidBearerTokenException.class);
        assertThat(calls).hasValue(6);
    }

    @BeforeEach
    void setUp() throws IOException, JOSEException {
        key = new ECKeyGenerator(Curve.P_256).keyID("resource-test").generate();
        server.setDispatcher(new Dispatcher() {
            @Override
            public MockResponse dispatch(RecordedRequest request) {
                if ("/oauth2/jwks".equals(request.getPath())) {
                    return new MockResponse().setHeader("Content-Type", "application/json")
                            .setBody(new JWKSet(key.toPublicJWK()).toString());
                }
                return new MockResponse().setResponseCode(500);
            }
        });
        server.start();
        issuer = server.url("/").toString().replaceAll("/+$", "");
    }

    @AfterEach
    void tearDown() throws IOException {
        SecurityContextHolder.clearContext();
        server.shutdown();
    }

    @Test
    void verifiesExactMachineIdentityWithoutResolvingUserRoles() throws JOSEException {
        String token = signed(Map.of());
        var verifier = new AccessTokenVerifier(issuer, issuer + "/oauth2/jwks", "api://orders", true);
        assertThatThrownBy(() -> new AccessTokenVerifier(issuer, issuer + "/oauth2/jwks", "api://orders", false).decode(token))
                .isInstanceOf(JwtException.class);
        var jwt = verifier.decode(token);
        var machine = MachinePrincipal.fromVerifiedJwt(jwt);
        assertThat(machine.hasScope("orders:read")).isTrue();
        assertThat(machine.hasScope("orders:write")).isFalse();
        assertThat(machine.hasScope("*:*")).isFalse();
        var calls = new AtomicInteger();
        var properties = new IamSecurityProperties();
        properties.setAllowMachineTokens(true);
        var converter = new IamJwtAuthenticationConverter((application, roles) -> {
            calls.incrementAndGet();
            throw new IllegalStateException("Machine must not resolve user roles");
        }, properties);
        SecurityContextHolder.getContext().setAuthentication(converter.convert(jwt));
        assertThat(IamContext.currentMachine()).contains(machine);
        assertThat(IamContext.currentUserOptional()).isEmpty();
        assertThat(IamContext.currentAccessToken()).isEmpty();
        assertThat(calls).hasValue(0);
        SecurityContextHolder.clearContext();
        assertThat(IamContext.currentMachine()).isEmpty();
    }

    @Test
    void classifiesUnavailableTrustedKeysAsDependencyFailure() throws JOSEException {
        server.setDispatcher(new Dispatcher() {
            @Override
            public MockResponse dispatch(RecordedRequest request) {
                return new MockResponse().setResponseCode(503);
            }
        });
        var verifier = new AccessTokenVerifier(issuer, issuer + "/oauth2/jwks", "api://orders", true);
        String token = signed(Map.of());
        assertThatThrownBy(() -> verifier.decode(token))
                .isInstanceOf(AuthenticationDependencyException.class);
    }

    @Test
    void rejectsConfusedIdentityTargetLifetimeAndScopeVectors() throws JOSEException {
        var verifier = new AccessTokenVerifier(issuer, issuer + "/oauth2/jwks", "api://orders", true);
        List<Map<String, Object>> vectors = List.of(
                Map.of("aud", "api://other"), Map.of("aud", List.of("api://orders", "api://other")),
                Map.of("iss", "https://wrong.example"), Map.of("roles", List.of()), Map.of("sid", "user-session"),
                Map.of("scope", "*:*", "scp", List.of("*:*")), Map.of("scp", List.of("orders:write")),
                Map.of("scope", "orders:read orders:read"), Map.of("app_id", "other"), Map.of("azp", "other"),
                Map.of("token_use", "user"), Map.of("exp", Date.from(Instant.now().plusSeconds(600))),
                Map.of("iat", Date.from(Instant.now().plusSeconds(60)), "exp", Date.from(Instant.now().plusSeconds(360))),
                Map.of("iat", Date.from(Instant.now().minusSeconds(331)), "exp", Date.from(Instant.now().minusSeconds(31))));
        for (Map<String, Object> vector : vectors) {
            String token = signed(vector);
            assertThatThrownBy(() -> verifier.decode(token)).as("Rejected claim vector %s", vector.keySet()).isInstanceOf(JwtException.class);
        }
    }

    @Test
    void preservesUserTimestampAllowanceWithoutRelaxingMachineExpiry() throws JOSEException {
        for (boolean allowMachines : List.of(false, true)) {
            var verifier = new AccessTokenVerifier(issuer, issuer + "/oauth2/jwks", "api://orders", allowMachines);
            Instant now = Instant.now();
            var userClaims = new JWTClaimsSet.Builder().issuer(issuer).audience("api://orders").subject("user-1")
                    .issueTime(Date.from(now.minusSeconds(400))).expirationTime(Date.from(now.minusSeconds(45))).build();
            var userToken = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.ES256).keyID(key.getKeyID()).build(), userClaims);
            userToken.sign(new ECDSASigner(key));
            assertThat(verifier.decode(userToken.serialize()).getSubject()).isEqualTo("user-1");
            String machineToken = signed(Map.of(
                    "iat", Date.from(now.minusSeconds(345)), "exp", Date.from(now.minusSeconds(45))));
            assertThatThrownBy(() -> verifier.decode(machineToken)).isInstanceOf(JwtException.class);
        }
    }

    @Test
    void tokenClientUsesExplicitScopesAndRejectsRefreshAndWidening() throws Exception {
        server.setDispatcher(new Dispatcher() {
            @Override
            public MockResponse dispatch(RecordedRequest request) {
                return new MockResponse().setHeader("Content-Type", "application/json")
                        .setBody("{\"access_token\":\"fixture-token\",\"token_type\":\"Bearer\",\"expires_in\":300,\"scope\":\"orders:read\"}");
            }
        });
        var client = new ClientCredentialsTokenClient(issuer, "service-a", "fixture-secret", Set.of("orders:read"));
        var token = client.requestToken();
        assertThat(token.scopes()).containsExactly("orders:read");
        assertThat(token.toString()).doesNotContain(token.accessToken());
        var request = server.takeRequest();
        assertThat(request.getPath()).isEqualTo("/oauth2/token");
        assertThat(request.getBody().readUtf8()).contains("grant_type=client_credentials", "scope=orders%3Aread");
        server.setDispatcher(new Dispatcher() {
            @Override
            public MockResponse dispatch(RecordedRequest request) {
                return new MockResponse().setHeader("Content-Type", "application/json")
                        .setBody("{\"access_token\":\"fixture\",\"token_type\":\"Bearer\",\"expires_in\":300,\"scope\":\"orders:read\",\"refresh_token\":null}");
            }
        });
        assertThatThrownBy(client::requestToken).isInstanceOf(ClientCredentialsTokenClient.MachineTokenException.class);
    }

    private String signed(Map<String, Object> overrides) throws JOSEException {
        Instant now = Instant.now();
        var builder = new JWTClaimsSet.Builder().issuer(issuer).audience("api://orders").subject("client:service-a")
                .claim("app_id", "019a9fff-1234-7000-8000-000000000001").claim("client_id", "service-a")
                .claim("azp", "service-a").claim("token_use", "machine").claim("grant_type", "client_credentials")
                .jwtID("test-token-id").issueTime(Date.from(now)).expirationTime(Date.from(now.plusSeconds(300)))
                .claim("scope", "orders:read").claim("scp", List.of("orders:read"));
        overrides.forEach(builder::claim);
        var jwt = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.ES256).keyID(key.getKeyID()).build(), builder.build());
        jwt.sign(new ECDSASigner(key));
        return jwt.serialize();
    }
}
