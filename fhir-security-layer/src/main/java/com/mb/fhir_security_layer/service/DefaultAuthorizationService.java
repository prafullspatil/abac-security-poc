package com.mb.fhir_security_layer.service;

import com.mb.fhir_security_layer.engine.PolicyDecisionPoint;
import com.mb.fhir_security_layer.exception.FhirAccessDeniedException;
import com.mb.fhir_security_layer.model.AuthorizationContext;
import com.mb.fhir_security_layer.model.Decision;

/**
 * Default {@link AuthorizationService} that delegates evaluation to the {@link PolicyDecisionPoint}
 * and converts a denial into a {@link FhirAccessDeniedException}.
 */
public class DefaultAuthorizationService implements AuthorizationService {

    private final PolicyDecisionPoint policyDecisionPoint;
    private final String accessDeniedMessage;

    public DefaultAuthorizationService(PolicyDecisionPoint policyDecisionPoint, String accessDeniedMessage) {
        this.policyDecisionPoint = policyDecisionPoint;
        this.accessDeniedMessage = (accessDeniedMessage == null || accessDeniedMessage.isBlank())
                ? "Access Denied" : accessDeniedMessage;
    }

    @Override
    public Decision authorize(AuthorizationContext context) {
        return policyDecisionPoint.decide(context);
    }

    @Override
    public boolean isAllowed(AuthorizationContext context) {
        return authorize(context).isPermitted();
    }

    @Override
    public Decision checkAccess(AuthorizationContext context) throws FhirAccessDeniedException {
        Decision decision = authorize(context);
        if (!decision.isPermitted()) {
            throw new FhirAccessDeniedException(accessDeniedMessage, decision);
        }
        return decision;
    }
}
