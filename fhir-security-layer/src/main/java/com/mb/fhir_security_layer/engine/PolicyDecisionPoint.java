package com.mb.fhir_security_layer.engine;

import com.mb.fhir_security_layer.model.AuthorizationContext;
import com.mb.fhir_security_layer.model.Decision;

/**
 * The Policy Decision Point (PDP): the single authority that evaluates an {@link AuthorizationContext}
 * and returns a {@link Decision}. Enforcement points (the AOP aspect, the HAPI interceptor, manual
 * service calls) are Policy Enforcement Points that delegate here.
 *
 * <p>The PDP orchestrates the RBAC engine, the ABAC engine, and custom rules; applies the configured
 * combining algorithm; honours the SUPER_ADMIN override; and emits an audit record for every
 * decision.
 */
public interface PolicyDecisionPoint {

    Decision decide(AuthorizationContext context);
}
