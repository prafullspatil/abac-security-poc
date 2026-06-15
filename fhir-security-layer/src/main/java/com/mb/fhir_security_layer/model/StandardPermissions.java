package com.mb.fhir_security_layer.model;

/**
 * Canonical permission names. A permission is a fine-grained capability (resource + action) that
 * roles are granted in configuration. The {@code PermissionMapper} derives the permission required
 * by a request (e.g. {@code Patient} + {@code READ} → {@code PATIENT_READ}); these constants document
 * the default vocabulary and keep annotation values type-safe.
 */
public final class StandardPermissions {

    public static final String PATIENT_READ = "PATIENT_READ";
    public static final String PATIENT_READ_LIMITED = "PATIENT_READ_LIMITED";
    public static final String PATIENT_SEARCH = "PATIENT_SEARCH";
    public static final String PATIENT_CREATE = "PATIENT_CREATE";
    public static final String PATIENT_UPDATE = "PATIENT_UPDATE";
    public static final String PATIENT_DELETE = "PATIENT_DELETE";

    public static final String OBSERVATION_READ = "OBSERVATION_READ";
    public static final String OBSERVATION_SEARCH = "OBSERVATION_SEARCH";

    public static final String ENCOUNTER_READ = "ENCOUNTER_READ";
    public static final String PRACTITIONER_READ = "PRACTITIONER_READ";

    /** Administrative capability gate (operations / admin consoles, user management, reporting). */
    public static final String ADMIN_ACCESS = "ADMIN_ACCESS";

    /** Regulatory data access for STATE_BOARD workflows. */
    public static final String REGULATORY_READ = "REGULATORY_READ";

    private StandardPermissions() {
    }
}
