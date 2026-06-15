package com.mb.fhir_security_layer.security;

import org.springframework.core.convert.converter.Converter;
import org.springframework.security.authentication.AbstractAuthenticationToken;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;

import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * Converts a validated {@link Jwt} into a {@link JwtAuthenticationToken} whose granted authorities are
 * derived from the configured role and permission claims:
 * <ul>
 *   <li>each role {@code R} becomes authority {@code <authorityPrefix>R} (default {@code ROLE_R}), so
 *       Spring's {@code hasRole}/{@code @PreAuthorize} also work;</li>
 *   <li>each permission {@code P} becomes authority {@code P}.</li>
 * </ul>
 *
 * <p>This wiring authenticates the request and populates authorities; the fine-grained RBAC/ABAC
 * decision is made later by the {@code PolicyDecisionPoint} using the resolved {@code Subject}.
 */
public class FhirJwtAuthenticationConverter implements Converter<Jwt, AbstractAuthenticationToken> {

    private final JwtClaimMappings claims;

    public FhirJwtAuthenticationConverter(JwtClaimMappings claims) {
        this.claims = claims == null ? JwtClaimMappings.defaults() : claims;
    }

    @Override
    public AbstractAuthenticationToken convert(Jwt jwt) {
        Set<GrantedAuthority> authorities = new LinkedHashSet<>();
        String prefix = claims.authorityPrefix() == null ? "" : claims.authorityPrefix();

        for (String role : roles(jwt)) {
            authorities.add(new SimpleGrantedAuthority(prefix + role));
        }
        for (String permission : strings(jwt, claims.permissionsClaim())) {
            authorities.add(new SimpleGrantedAuthority(permission));
        }

        String principalName = jwt.getClaimAsString(claims.userIdClaim());
        if (principalName == null || principalName.isBlank()) {
            principalName = jwt.getSubject();
        }
        return new JwtAuthenticationToken(jwt, authorities, principalName);
    }

    private Set<String> roles(Jwt jwt) {
        Set<String> roles = new LinkedHashSet<>();
        roles.addAll(strings(jwt, claims.rolesClaim()));
        roles.addAll(strings(jwt, "role"));
        roles.addAll(strings(jwt, "roles"));
        return roles;
    }

    @SuppressWarnings("unchecked")
    private static Collection<String> strings(Jwt jwt, String claim) {
        Object value = jwt.getClaim(claim);
        if (value == null) {
            return List.of();
        }
        if (value instanceof Collection<?> collection) {
            return collection.stream().filter(java.util.Objects::nonNull).map(String::valueOf).toList();
        }
        String s = String.valueOf(value).trim();
        if (s.isEmpty()) {
            return List.of();
        }
        if (s.indexOf(',') >= 0 || s.indexOf(' ') >= 0) {
            return List.of(s.split("[,\\s]+"));
        }
        return List.of(s);
    }
}
