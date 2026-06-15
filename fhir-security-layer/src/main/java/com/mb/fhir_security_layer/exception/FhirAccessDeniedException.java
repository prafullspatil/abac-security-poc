package com.mb.fhir_security_layer.exception;

import com.mb.fhir_security_layer.model.Decision;
import org.springframework.security.access.AccessDeniedException;

/**
 * Thrown by enforcement points when authorization is denied. Extends Spring Security's
 * {@link AccessDeniedException} so it integrates with the standard security exception-translation
 * machinery, while additionally carrying the {@link Decision} that explains <em>why</em> (decider and
 * reason) for diagnostics and audit correlation.
 *
 * <p>The framework's {@code @RestControllerAdvice} renders this as
 * {@code 403 {"status":403,"message":"Access Denied"}}.
 */
public class FhirAccessDeniedException extends AccessDeniedException {

    private final transient Decision decision;

    public FhirAccessDeniedException(String message, Decision decision) {
        super(message);
        this.decision = decision;
    }

    public Decision getDecision() {
        return decision;
    }
}
