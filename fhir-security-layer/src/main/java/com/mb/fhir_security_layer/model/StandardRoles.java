package com.mb.fhir_security_layer.model;

/**
 * Canonical role names shipped with the framework. Roles are plain strings throughout the engine so
 * that organizations can define additional roles purely in configuration; these constants exist for
 * type-safety and to document the out-of-the-box role catalogue.
 */
public final class StandardRoles {

    /** Full clinical access to assigned patients and related resources. */
    public static final String CLINICIAN = "CLINICIAN";

    /** Acts on behalf of a clinician with limited, read-mostly access. */
    public static final String DELEGATE = "DELEGATE";

    /** Administrative / operational access (reporting, user mapping). */
    public static final String OPERATIONS = "OPERATIONS";

    /** Regulatory / licensing access and verification workflows. */
    public static final String STATE_BOARD = "STATE_BOARD";

    /** Organization-wide administration within a single tenant. */
    public static final String ADMIN = "ADMIN";

    /** Cross-tenant super user able to override policy (still audited). */
    public static final String SUPER_ADMIN = "SUPER_ADMIN";

    private StandardRoles() {
    }
}
