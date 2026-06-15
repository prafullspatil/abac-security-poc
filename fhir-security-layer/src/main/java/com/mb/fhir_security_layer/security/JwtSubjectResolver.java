package com.mb.fhir_security_layer.security;

import com.mb.fhir_security_layer.model.Subject;
import com.mb.fhir_security_layer.spi.SubjectResolver;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;

import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * Default {@link SubjectResolver}: builds the authorization {@link Subject} from JWT claims (the
 * primary path) or, as a fallback, from a non-JWT {@link Authentication}'s name and authorities.
 *
 * <p>Claim names are configurable via {@link JwtClaimMappings}. Roles and permissions may appear as
 * either a single string or an array; both the configured claim name and the conventional
 * {@code role}/{@code roles} pair are consulted so common token shapes work out of the box.
 */
public class JwtSubjectResolver implements SubjectResolver {

    private final JwtClaimMappings claims;

    public JwtSubjectResolver(JwtClaimMappings claims) {
        this.claims = claims == null ? JwtClaimMappings.defaults() : claims;
    }

    @Override
    public Optional<Subject> resolve(Authentication authentication) {
        if (authentication == null || !authentication.isAuthenticated()) {
            return Optional.empty();
        }
        Jwt jwt = extractJwt(authentication);
        if (jwt != null) {
            return Optional.of(fromJwt(jwt));
        }
        return Optional.of(fromAuthentication(authentication));
    }

    private Jwt extractJwt(Authentication authentication) {
        if (authentication instanceof JwtAuthenticationToken jwtAuth) {
            return jwtAuth.getToken();
        }
        if (authentication.getPrincipal() instanceof Jwt jwt) {
            return jwt;
        }
        return null;
    }

    private Subject fromJwt(Jwt jwt) {
        Map<String, Object> c = jwt.getClaims();
        String userId = firstNonBlank(asString(c.get(claims.userIdClaim())), jwt.getSubject());

        Subject.Builder builder = Subject.builder()
                .userId(userId)
                .organization(asString(c.get(claims.organizationClaim())))
                .department(asString(c.get(claims.departmentClaim())))
                .specialty(asString(c.get(claims.specialtyClaim())))
                .state(asString(c.get(claims.stateClaim())))
                .region(asString(c.get(claims.regionClaim())));

        // Roles: configured claim, then conventional singular/plural fallbacks.
        builder.roles(asStringCollection(c.get(claims.rolesClaim())));
        builder.roles(asStringCollection(c.get("role")));
        builder.roles(asStringCollection(c.get("roles")));

        builder.permissions(asStringCollection(c.get(claims.permissionsClaim())));

        // Preserve any extra claims for custom rules / SpEL.
        c.forEach((k, v) -> builder.attribute(k, v));
        return builder.build();
    }

    private Subject fromAuthentication(Authentication authentication) {
        Subject.Builder builder = Subject.builder().userId(authentication.getName());
        String prefix = claims.authorityPrefix();
        for (GrantedAuthority authority : authentication.getAuthorities()) {
            String a = authority.getAuthority();
            if (prefix != null && !prefix.isEmpty() && a.startsWith(prefix)) {
                builder.role(a.substring(prefix.length()));
            } else {
                builder.permission(a);
            }
        }
        return builder.build();
    }

    // ---- claim parsing helpers ----

    private static String asString(Object value) {
        return value == null ? null : String.valueOf(value);
    }

    @SuppressWarnings("unchecked")
    private static Collection<String> asStringCollection(Object value) {
        if (value == null) {
            return List.of();
        }
        if (value instanceof Collection<?> collection) {
            List<String> out = new ArrayList<>(collection.size());
            for (Object o : collection) {
                if (o != null) {
                    out.add(String.valueOf(o));
                }
            }
            return out;
        }
        String s = String.valueOf(value).trim();
        if (s.isEmpty()) {
            return List.of();
        }
        // Allow space- or comma-separated scope-style strings ("CLINICIAN ADMIN").
        if (s.indexOf(',') >= 0 || s.indexOf(' ') >= 0) {
            return List.of(s.split("[,\\s]+"));
        }
        return List.of(s);
    }

    private static String firstNonBlank(String a, String b) {
        return (a != null && !a.isBlank()) ? a : b;
    }
}
