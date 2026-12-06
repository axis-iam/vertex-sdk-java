package com.chaosguide.iam.vertex.machine;

import com.nimbusds.jose.RemoteKeySourceException;
import org.springframework.security.oauth2.core.DelegatingOAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2TokenValidatorResult;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.BadJwtException;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtIssuerValidator;
import org.springframework.security.oauth2.jwt.JwtException;
import org.springframework.security.oauth2.jwt.JwtTimestampValidator;
import org.springframework.security.oauth2.jwt.JwtValidators;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;

import java.time.Duration;
import java.time.Instant;

public final class AccessTokenVerifier implements JwtDecoder {
    private final NimbusJwtDecoder decoder;
    private final boolean allowMachines;

    public AccessTokenVerifier(String issuer, String jwksUri, String resourceAudience, boolean allowMachines) {
        String trustedIssuer = ClientCredentialsTokenClient.trustedBaseUrl(issuer);
        String trustedJwks = ClientCredentialsTokenClient.trustedBaseUrl(jwksUri);
        if (resourceAudience == null || resourceAudience.isBlank()) throw new IllegalArgumentException("Resource audience is required");
        this.allowMachines = allowMachines;
        decoder = NimbusJwtDecoder.withJwkSetUri(trustedJwks).jwsAlgorithms(algorithms -> {
            algorithms.clear();
            algorithms.add(SignatureAlgorithm.ES256);
            algorithms.add(SignatureAlgorithm.RS256);
        }).build();
        var userValidator = JwtValidators.createDefaultWithIssuer(trustedIssuer);
        var machineValidator = new DelegatingOAuth2TokenValidator<>(
                new JwtIssuerValidator(trustedIssuer), new JwtTimestampValidator(Duration.ofSeconds(30)));
        decoder.setJwtValidator(new DelegatingOAuth2TokenValidator<>(
                jwt -> (MachinePrincipal.isMachine(jwt) ? machineValidator : userValidator).validate(jwt),
                jwt -> jwt.getAudience() != null && jwt.getAudience().contains(resourceAudience)
                        ? OAuth2TokenValidatorResult.success()
                        : OAuth2TokenValidatorResult.failure(new OAuth2Error("invalid_token", "Invalid resource audience", null))));
    }

    @Override
    public Jwt decode(String token) {
        Jwt jwt;
        try {
            jwt = decoder.decode(token);
        } catch (JwtException failure) {
            Throwable cause = failure;
            while (cause != null) {
                if (cause instanceof RemoteKeySourceException) throw new AuthenticationDependencyException();
                cause = cause.getCause();
            }
            throw failure;
        }
        if (MachinePrincipal.isMachine(jwt)) {
            if (!allowMachines || !"ES256".equals(jwt.getHeaders().get("alg"))) {
                throw new BadJwtException("Machine tokens are not accepted");
            }
            MachinePrincipal.fromVerifiedJwt(jwt);
            if (jwt.getIssuedAt().isAfter(Instant.now().plusSeconds(30))) {
                throw new BadJwtException("Invalid machine token lifetime");
            }
        }
        return jwt;
    }

    public MachinePrincipal verifyMachine(String token) {
        return MachinePrincipal.fromVerifiedJwt(decode(token));
    }
}
