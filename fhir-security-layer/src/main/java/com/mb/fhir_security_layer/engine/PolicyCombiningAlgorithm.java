package com.mb.fhir_security_layer.engine;

/**
 * Strategy for combining the individual {@code Decision}s produced by the RBAC engine, the ABAC
 * engine, and custom {@code AccessRule}s into a single outcome.
 */
public enum PolicyCombiningAlgorithm {

    /**
     * Any DENY results in DENY; otherwise PERMIT requires at least one explicit PERMIT (default-deny
     * base). This is the fail-secure default and the recommended choice for PHI access.
     */
    DENY_OVERRIDES,

    /**
     * Any PERMIT results in PERMIT; otherwise any DENY results in DENY; otherwise default-deny.
     * Advanced/relaxed — an attribute permit can override an RBAC denial, so use with care.
     */
    PERMIT_OVERRIDES
}
