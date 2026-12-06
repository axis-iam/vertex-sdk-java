package com.chaosguide.iam.vertex.machine;

import org.springframework.security.oauth2.jwt.JwtException;

public final class AuthenticationDependencyException extends JwtException {
    public AuthenticationDependencyException() {
        super("Authentication service unavailable");
    }
}
