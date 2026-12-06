package com.chaosguide.iam.vertex.machine;

import com.chaosguide.iam.vertex.exception.IamSdkException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import okhttp3.Credentials;
import okhttp3.FormBody;
import okhttp3.OkHttpClient;
import okhttp3.Request;

import java.io.IOException;
import java.net.URI;
import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.LinkedHashSet;
import java.util.Set;
import java.util.TreeSet;

public final class ClientCredentialsTokenClient {
    private final String endpoint;
    private final String clientId;
    private final String clientSecret;
    private final Set<String> scopes;
    private final OkHttpClient http;
    private final ObjectMapper mapper = new ObjectMapper();

    public ClientCredentialsTokenClient(String issuer, String clientId, String clientSecret, Set<String> scopes) {
        this(issuer, clientId, clientSecret, scopes, Duration.ofSeconds(5));
    }

    public ClientCredentialsTokenClient(String issuer, String clientId, String clientSecret,
                                        Set<String> scopes, Duration timeout) {
        this.endpoint = trustedBaseUrl(issuer) + "/oauth2/token";
        this.clientId = required(clientId, "clientId");
        if (clientId.contains(":")) throw new IllegalArgumentException("Invalid machine clientId");
        this.clientSecret = required(clientSecret, "clientSecret");
        if (scopes == null || scopes.isEmpty() || scopes.stream().anyMatch(scope -> !exactScope(scope))) {
            throw new IllegalArgumentException("Explicit nonempty exact scopes are required");
        }
        this.scopes = Set.copyOf(scopes);
        if (timeout == null || timeout.isNegative() || timeout.isZero()) {
            throw new IllegalArgumentException("Positive timeout is required");
        }
        this.http = new OkHttpClient.Builder().callTimeout(timeout).connectTimeout(timeout)
                .readTimeout(timeout).followRedirects(false).followSslRedirects(false)
                .retryOnConnectionFailure(false).build();
    }

    public MachineAccessToken requestToken() {
        Instant requestedAt = Instant.now();
        var body = new FormBody.Builder().add("grant_type", "client_credentials")
                .add("scope", String.join(" ", new TreeSet<>(scopes))).build();
        var request = new Request.Builder().url(endpoint)
                .header("Authorization", Credentials.basic(clientId, clientSecret)).post(body).build();
        try (var response = http.newCall(request).execute()) {
            if (!response.isSuccessful()) {
                throw new MachineTokenException(response.code() >= 500 ? 503 : 401,
                        "Machine token request was rejected");
            }
            if (response.body() == null || response.body().contentLength() > 65536) {
                throw new MachineTokenException(503, "Invalid machine token response");
            }
            byte[] bytes = response.body().byteStream().readNBytes(65537);
            if (bytes.length > 65536) throw new MachineTokenException(503, "Invalid machine token response");
            JsonNode value = mapper.readTree(bytes);
            if (value == null || !value.isObject() || !value.path("access_token").isTextual()
                    || value.path("access_token").asText().isBlank()
                    || !"Bearer".equalsIgnoreCase(value.path("token_type").asText())
                    || !value.path("expires_in").isIntegralNumber()
                    || value.path("expires_in").asLong() <= 0 || value.path("expires_in").asLong() > 300
                    || !value.path("scope").isTextual() || value.has("refresh_token") || value.has("id_token")) {
                throw new MachineTokenException(503, "Invalid machine token response");
            }
            var returnedScopes = Arrays.asList(value.path("scope").asText().split(" ", -1));
            Set<String> granted = new LinkedHashSet<>(returnedScopes);
            if (granted.size() != returnedScopes.size() || !granted.equals(scopes)) {
                throw new MachineTokenException(503, "Unexpected machine token scope");
            }
            return new MachineAccessToken(value.path("access_token").asText(), granted,
                    requestedAt.plusSeconds(value.path("expires_in").asLong()));
        } catch (IOException failure) {
            throw new MachineTokenException(503, "Machine token endpoint is unavailable");
        }
    }

    static boolean exactScope(String scope) {
        return scope != null && scope.matches("[A-Za-z0-9_.-]+:[A-Za-z0-9_.-]+");
    }

    public static String trustedBaseUrl(String value) {
        URI uri;
        try {
            uri = URI.create(required(value, "issuer"));
        } catch (IllegalArgumentException invalid) {
            throw new IllegalArgumentException("Valid trusted issuer URL is required");
        }
        boolean local = Set.of("localhost", "127.0.0.1", "[::1]").contains(uri.getHost() == null ? "" : uri.getHost());
        if (uri.getHost() == null || uri.getUserInfo() != null || uri.getQuery() != null || uri.getFragment() != null
                || !("https".equals(uri.getScheme()) || local && "http".equals(uri.getScheme()))) {
            throw new IllegalArgumentException("HTTPS issuer URL is required outside localhost");
        }
        return uri.toString().replaceAll("/+$", "");
    }

    private static String required(String value, String field) {
        if (value == null || value.isBlank()) throw new IllegalArgumentException(field + " is required");
        return value;
    }

    public record MachineAccessToken(String accessToken, Set<String> scopes, Instant expiresAt) {
        public MachineAccessToken { scopes = Set.copyOf(scopes); }
        @Override public String toString() { return "MachineAccessToken[redacted]"; }
    }

    public static final class MachineTokenException extends IamSdkException {
        private final int status;
        public MachineTokenException(int status, String message) { super(message); this.status = status; }
        public int status() { return status; }
    }
}
