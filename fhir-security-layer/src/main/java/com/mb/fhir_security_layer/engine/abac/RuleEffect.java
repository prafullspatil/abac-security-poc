package com.mb.fhir_security_layer.engine.abac;

/**
 * How an ABAC rule's boolean condition maps onto a three-valued {@code AccessDecision}.
 */
public enum RuleEffect {

    /** Constraint that must hold: condition true → PERMIT, false → DENY. Models "allow access only if ...". */
    REQUIRE,

    /** Positive grant: condition true → PERMIT, false → NOT_APPLICABLE. */
    ALLOW,

    /** Explicit prohibition: condition true → DENY, false → NOT_APPLICABLE. */
    DENY
}
