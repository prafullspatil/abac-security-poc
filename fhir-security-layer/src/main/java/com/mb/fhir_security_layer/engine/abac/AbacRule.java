package com.mb.fhir_security_layer.engine.abac;

import com.mb.fhir_security_layer.model.AuthorizationContext;
import com.mb.fhir_security_layer.model.Decision;

/**
 * A single attribute-based rule. Unlike the public {@code AccessRule} SPI (which returns a boolean),
 * ABAC rules return a three-valued {@link Decision} so the engine can distinguish "constraint
 * violated" (DENY) from "rule does not apply" (NOT_APPLICABLE).
 *
 * <p>Built-in implementations: {@link SameOrganizationRule}, {@link AssignedClinicianRule}, and
 * {@link SpelAbacRule} (declarative rules from {@code fhir-security.abac.rules}).
 */
public interface AbacRule {

    /** Evaluate the rule; only invoked when {@link #supports(AuthorizationContext)} is {@code true}. */
    Decision evaluate(AuthorizationContext context);

    /** Whether the rule applies to this context (e.g. matching resource type / subject role). */
    boolean supports(AuthorizationContext context);

    default String getName() {
        return getClass().getSimpleName();
    }

    default int getOrder() {
        return 0;
    }
}
