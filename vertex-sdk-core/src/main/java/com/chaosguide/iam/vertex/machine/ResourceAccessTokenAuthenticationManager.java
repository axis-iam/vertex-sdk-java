package com.chaosguide.iam.vertex.machine;

import com.chaosguide.iam.vertex.jwt.IamJwtAuthenticationConverter;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import okhttp3.Credentials;
import okhttp3.FormBody;
import okhttp3.OkHttpClient;
import okhttp3.Request;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.AuthenticationServiceException;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.jwt.JwtClaimAccessor;
import org.springframework.security.oauth2.jwt.JwtException;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.server.resource.InvalidBearerTokenException;
import org.springframework.security.oauth2.server.resource.authentication.BearerTokenAuthenticationToken;

import java.io.IOException;
import java.time.Duration;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

public final class ResourceAccessTokenAuthenticationManager implements AuthenticationManager {
    private final JwtDecoder jwt;
    private final IamJwtAuthenticationConverter converter;
    private final String issuer;
    private final String audience;
    private final Set<String> formats;
    private final String endpoint;
    private final String authorization;
    private final OkHttpClient http = new OkHttpClient.Builder().callTimeout(Duration.ofSeconds(2))
            .connectTimeout(Duration.ofSeconds(1)).retryOnConnectionFailure(false).followRedirects(false).followSslRedirects(false).build();
    private final ObjectMapper json = new ObjectMapper();

    public ResourceAccessTokenAuthenticationManager(JwtDecoder jwt, IamJwtAuthenticationConverter converter,
            String issuer, String audience, Set<String> formats, String endpoint, String clientId, String secret) {
        this.jwt = jwt;
        this.converter = converter;
        this.issuer = ClientCredentialsTokenClient.trustedBaseUrl(issuer);
        this.audience = audience;
        this.formats = Set.copyOf(formats);
        if (formats.isEmpty() || !Set.of("JWT", "OPAQUE").containsAll(formats)) throw new IllegalArgumentException("Accepted formats are required");
        if (formats.contains("OPAQUE")) {
            if (audience == null || audience.isBlank()) throw new IllegalArgumentException("Opaque resource audience is required");
            this.endpoint = ClientCredentialsTokenClient.trustedBaseUrl(endpoint);
            if (clientId == null || clientId.isBlank() || clientId.contains(":") || secret == null || secret.isBlank())
                throw new IllegalArgumentException("Opaque introspection credentials are required");
            authorization = Credentials.basic(clientId, secret);
        } else { this.endpoint = null; authorization = null; }
    }

    @Override
    public Authentication authenticate(Authentication input) {
        String value = ((BearerTokenAuthenticationToken) input).getToken();
        if (value.matches("[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+")) {
            if (!formats.contains("JWT")) throw new InvalidBearerTokenException("JWT is not accepted");
            try {
                return converter.convert(jwt.decode(value));
            } catch (AuthenticationDependencyException failure) {
                throw dependency();
            } catch (JwtException failure) {
                throw invalid();
            }
        }
        if (!formats.contains("OPAQUE") || !value.matches("av_at_v1_[A-Za-z0-9_-]{43}")) throw new InvalidBearerTokenException("Invalid token representation");
        Map<String, Object> claims;
        var request = new Request.Builder().url(endpoint).header("Authorization", authorization).header("Cache-Control", "no-store")
                .post(new FormBody.Builder().add("token", value).build()).build();
        try (var response = http.newCall(request).execute()) {
            if (response.code() != 200 || response.body() == null) throw dependency();
            byte[] data = response.body().byteStream().readNBytes(65537);
            if (data.length > 65536) throw dependency();
            claims = json.readValue(data, new TypeReference<>() {});
        } catch (IOException failure) { throw dependency(); }
        if (claims == null || !(claims.get("active") instanceof Boolean active)) throw dependency();
        if (!active) throw new InvalidBearerTokenException("Inactive access token");
        try {
            Instant issued = epoch(claims.get("iat"));
            Instant expires = epoch(claims.get("exp"));
            var normalized = new LinkedHashMap<>(claims);
            normalized.put("iat", issued);
            normalized.put("exp", expires);
            JwtClaimAccessor accessor = () -> normalized;
            if (!issuer.equals(accessor.getClaimAsString("iss")) || !accessor.getAudience().contains(audience)
                    || !expires.isAfter(Instant.now()) || issued.isAfter(Instant.now()) || !expires.isAfter(issued)
                    || accessor.getSubject() == null || accessor.getId() == null || accessor.getId().isBlank()
                    || accessor.getClaimAsString("client_id") == null || !accessor.getClaimAsString("client_id").equals(accessor.getClaimAsString("azp"))) throw invalid();
            UUID.fromString(accessor.getClaimAsString("app_id"));
            if (!MachinePrincipal.isMachine(accessor)) {
                UUID.fromString(accessor.getSubject());
                if (accessor.getClaimAsString("sid") == null || accessor.getClaimAsString("sid").isBlank()) throw invalid();
            }
            return converter.convertOpaque(value, normalized);
        } catch (IllegalArgumentException | NullPointerException | ClassCastException | JwtException failure) { throw invalid(); }
    }

    private static Instant epoch(Object value) {
        if (!(value instanceof Integer || value instanceof Long)) throw invalid();
        return Instant.ofEpochSecond(((Number) value).longValue());
    }

    private static InvalidBearerTokenException invalid() { return new InvalidBearerTokenException("Invalid access token binding"); }
    private static AuthenticationServiceException dependency() { return new AuthenticationServiceException("Authentication service unavailable", new AuthenticationDependencyException()); }
}
