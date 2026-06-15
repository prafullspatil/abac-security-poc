package com.mb.fhir_security_layer.service;

import com.mb.fhir_security_layer.exception.FhirAccessDeniedException;
import com.mb.fhir_security_layer.model.AuthorizationContext;
import com.mb.fhir_security_layer.model.Decision;

/**
 * Application-facing facade over the {@code PolicyDecisionPoint}. Enforcement points (the AOP aspect,
 * the HAPI interceptor) and application code that wants to authorize programmatically depend on this
 * interface rather than the PDP directly.
 */
public interface AuthorizationService {

    /** Evaluate access and return the full {@link Decision} (including obligations). Never throws on deny. */
    Decision authorize(AuthorizationContext context);

    /** Convenience boolean form of {@link #authorize(AuthorizationContext)}. */
    boolean isAllowed(AuthorizationContext context);

    /**
     * Evaluate access and enforce it: returns the permit {@link Decision} or throws
     * {@link FhirAccessDeniedException} if denied.
     */
    Decision checkAccess(AuthorizationContext context) throws FhirAccessDeniedException;
}
