package com.chaosguide.iam.vertex.jwt;

import com.chaosguide.iam.vertex.IamSecurityProperties;
import com.chaosguide.iam.vertex.authz.PermissionResolver;
import com.chaosguide.iam.vertex.machine.MachinePrincipal;
import org.springframework.core.convert.converter.Converter;
import org.springframework.security.authentication.AbstractAuthenticationToken;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtClaimAccessor;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.server.resource.BearerTokenErrorCodes;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.security.oauth2.server.resource.authentication.BearerTokenAuthentication;
import org.springframework.security.oauth2.core.DefaultOAuth2AuthenticatedPrincipal;
import org.springframework.security.oauth2.core.OAuth2AccessToken;
import java.util.Map;

import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.Set;

/**
 * 把 IAM 签发的 {@link Jwt} 转成 Spring Security 使用的 {@link JwtAuthenticationToken}。
 *
 * <p>最终 authorities 来自两部分：
 * <ul>
 *   <li>JWT 的 {@code roles} claim 转成 {@code ROLE_<role>}。</li>
 *   <li>通过 {@link PermissionResolver#resolve(String, Set)} 解析出的 {@code resource:action} 权限。</li>
 * </ul>
 *
 * <p>注意：这里不会读取、信任或合并 JWT 里的 {@code permissions} claim。权限必须运行时解析，避免 token
 * 过大以及权限撤销延迟。
 */
public class IamJwtAuthenticationConverter implements Converter<Jwt, AbstractAuthenticationToken> {

    private final PermissionResolver resolver;
    private final boolean allowMachines;

    public IamJwtAuthenticationConverter(PermissionResolver resolver, IamSecurityProperties props) {
        this.resolver = resolver;
        this.allowMachines = props.isAllowMachineTokens();
    }

    @Override
    public AbstractAuthenticationToken convert(Jwt jwt) {
        if (MachinePrincipal.isMachine(jwt)) {
            if (!allowMachines) throw new OAuth2AuthenticationException(BearerTokenErrorCodes.INVALID_TOKEN);
            var machine = MachinePrincipal.fromVerifiedJwt(jwt);
            var authorities = machine.scopes().stream().map(SimpleGrantedAuthority::new).toList();
            return new JwtAuthenticationToken(jwt, authorities, machine.subject());
        }
        Set<String> roles = readStringSet(jwt, "roles");
        String appId = resolveAppId(jwt);

        Collection<GrantedAuthority> authorities = new ArrayList<>();
        for (String role : roles) {
            // 保留 Spring Security hasRole/ROLE_ 生态习惯；权限本身则保持 resource:action。
            authorities.add(new SimpleGrantedAuthority("ROLE_" + role));
        }

        Set<String> permissions = new LinkedHashSet<>();
        if (!roles.isEmpty()) {
            try {
                permissions.addAll(resolver.resolve(appId, roles));
            } catch (RuntimeException e) {
                // fail-close：解析失败时不静默降级为空权限，交给 Spring Security/调用方决定响应。
                throw e;
            }
        }
        for (String perm : permissions) {
            authorities.add(new SimpleGrantedAuthority(perm));
        }

        String principalName = jwt.getSubject() != null ? jwt.getSubject() : "anonymous";
        return new JwtAuthenticationToken(jwt, authorities, principalName);
    }

    public AbstractAuthenticationToken convertOpaque(String value, Map<String, Object> claims) {
        JwtClaimAccessor accessor = () -> claims;
        Collection<GrantedAuthority> authorities = new ArrayList<>();
        if (MachinePrincipal.isMachine(accessor)) {
            if (!allowMachines) throw new OAuth2AuthenticationException(BearerTokenErrorCodes.INVALID_TOKEN);
            var machine = MachinePrincipal.fromVerifiedJwt(accessor);
            machine.scopes().forEach(scope -> authorities.add(new SimpleGrantedAuthority(scope)));
        } else {
            var roles = readStringSet(accessor, "roles");
            roles.forEach(role -> authorities.add(new SimpleGrantedAuthority("ROLE_" + role)));
            if (!roles.isEmpty()) resolver.resolve(resolveAppId(accessor), roles).forEach(permission -> authorities.add(new SimpleGrantedAuthority(permission)));
        }
        var principal = new DefaultOAuth2AuthenticatedPrincipal(accessor.getSubject(), claims, authorities);
        var token = new OAuth2AccessToken(OAuth2AccessToken.TokenType.BEARER, value, accessor.getIssuedAt(), accessor.getExpiresAt());
        return new BearerTokenAuthentication(principal, token, authorities);
    }

    private String resolveAppId(JwtClaimAccessor jwt) {
        // app_id 是 Application 上下文；aud 和 clientId 分别属于资源服务及 OAuth client。
        Object appId = jwt.getClaim("app_id");
        if (appId instanceof String s && !s.isBlank()) {
            return s;
        }
        throw new OAuth2AuthenticationException(BearerTokenErrorCodes.INVALID_TOKEN);
    }

    private Set<String> readStringSet(JwtClaimAccessor jwt, String claim) {
        Object value = jwt.getClaim(claim);
        if (value == null) {
            return Collections.emptySet();
        }
        if (value instanceof Collection<?> c) {
            Set<String> out = new LinkedHashSet<>();
            for (Object item : c) {
                if (item instanceof String s && !s.isBlank()) {
                    out.add(s);
                }
            }
            return out;
        }
        if (value instanceof String s && !s.isBlank()) {
            return Set.of(s);
        }
        return Collections.emptySet();
    }
}
