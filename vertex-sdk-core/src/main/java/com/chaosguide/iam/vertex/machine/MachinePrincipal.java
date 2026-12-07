package com.chaosguide.iam.vertex.machine;

import org.springframework.security.oauth2.jwt.BadJwtException;
import org.springframework.security.oauth2.jwt.JwtClaimAccessor;

import java.time.Duration;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.UUID;

public record MachinePrincipal(String subject, String applicationId, String clientId, Set<String> scopes) {
    public MachinePrincipal { scopes = Set.copyOf(scopes); }

    public boolean hasScope(String scope) { return ClientCredentialsTokenClient.exactScope(scope) && scopes.contains(scope); }

    public static boolean isMachine(JwtClaimAccessor jwt) {
        return "machine".equals(jwt.getClaims().get("token_use"))
                || "client_credentials".equals(jwt.getClaims().get("grant_type"))
                || jwt.getSubject() != null && jwt.getSubject().startsWith("client:");
    }

    public static MachinePrincipal fromVerifiedJwt(JwtClaimAccessor jwt) {
        String clientId = text(jwt, "client_id");
        String appId = text(jwt, "app_id");
        try {
            if (!UUID.fromString(appId).toString().equalsIgnoreCase(appId)) throw invalid();
        } catch (IllegalArgumentException invalid) { throw invalid(); }
        if (!"machine".equals(jwt.getClaims().get("token_use"))
                || !"client_credentials".equals(jwt.getClaims().get("grant_type"))
                || !clientId.equals(text(jwt, "azp")) || !("client:" + clientId).equals(jwt.getSubject())
                || jwt.getAudience().size() != 1 || text(jwt, "jti").isBlank()
                || jwt.getIssuedAt() == null || jwt.getExpiresAt() == null
                || !Duration.between(jwt.getIssuedAt(), jwt.getExpiresAt()).equals(Duration.ofSeconds(300))
                || List.of("sid", "roles", "permissions", "org_id", "org_role", "act", "email", "workspace_id")
                        .stream().anyMatch(jwt.getClaims()::containsKey)) throw invalid();
        String scope = text(jwt, "scope");
        List<String> values = Arrays.asList(scope.split(" ", -1));
        if (values.isEmpty() || values.stream().anyMatch(value -> !ClientCredentialsTokenClient.exactScope(value))
                || new HashSet<>(values).size() != values.size()) throw invalid();
        Object scp = jwt.getClaims().get("scp");
        if (!(scp instanceof List<?> list) || list.size() != values.size()
                || !new HashSet<>(list).equals(new HashSet<>(values))) throw invalid();
        return new MachinePrincipal(jwt.getSubject(), appId, clientId, Set.copyOf(values));
    }

    private static String text(JwtClaimAccessor jwt, String name) {
        Object value = jwt.getClaims().get(name);
        if (value instanceof String text && !text.isBlank()) return text;
        throw invalid();
    }

    private static BadJwtException invalid() { return new BadJwtException("Invalid machine token claims"); }
}
