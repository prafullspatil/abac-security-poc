package com.mb.fhir_security_layer.security;

import com.mb.fhir_security_layer.model.Subject;
import org.springframework.security.core.AuthenticatedPrincipal;

import java.io.Serializable;

/**
 * A convenience principal wrapping the resolved {@link Subject}, for application code that prefers to
 * inject the authenticated user via {@code @AuthenticationPrincipal} rather than re-resolving from the
 * JWT. The framework itself drives decisions from the {@code Subject}; this type is purely for
 * ergonomics in consuming applications.
 */
public final class FhirUserPrincipal implements AuthenticatedPrincipal, Serializable {

    private final transient Subject subject;
    private final String name;

    public FhirUserPrincipal(Subject subject) {
        this.subject = subject;
        this.name = subject == null ? null : subject.getUserId();
    }

    public Subject getSubject() {
        return subject;
    }

    @Override
    public String getName() {
        return name;
    }
}
