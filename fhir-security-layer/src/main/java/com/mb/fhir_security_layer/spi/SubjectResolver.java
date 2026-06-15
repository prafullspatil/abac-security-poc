package com.mb.fhir_security_layer.spi;

import com.mb.fhir_security_layer.model.Subject;
import org.springframework.security.core.Authentication;

import java.util.Optional;

/**
 * Policy Information Point (PIP) that builds the authorization {@link Subject} from the current
 * Spring Security {@link Authentication}. The default implementation
 * ({@code JwtSubjectResolver}) extracts roles, permissions, organization, department, specialty,
 * state and region from configurable JWT claims.
 *
 * <p>Override with your own {@code @Component} to source the subject from a session, a user-service
 * lookup, or a different token shape.
 */
public interface SubjectResolver {

    /**
     * @param authentication the authenticated principal (e.g. a {@code JwtAuthenticationToken}); may be
     *                       {@code null}/unauthenticated, in which case an empty result is returned
     * @return the resolved subject, or empty if no authenticated subject is available
     */
    Optional<Subject> resolve(Authentication authentication);
}
