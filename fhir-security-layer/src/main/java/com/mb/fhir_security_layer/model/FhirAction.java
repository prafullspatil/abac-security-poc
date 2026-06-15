package com.mb.fhir_security_layer.model;

/**
 * The logical FHIR operation being attempted, independent of transport (REST verb, HAPI hook, etc.).
 *
 * <p>Enforcement points translate their native operation representation into a {@code FhirAction}
 * so that RBAC/ABAC rules can reason about intent uniformly. For example the AOP aspect maps the
 * {@code action} attribute of {@code @FhirAccess}, while the HAPI interceptor maps HAPI's
 * {@code RestOperationTypeEnum}.
 */
public enum FhirAction {

    READ,
    VREAD,
    SEARCH,
    HISTORY,
    CREATE,
    UPDATE,
    PATCH,
    DELETE,
    OPERATION,
    UNKNOWN;

    /** Mutating operations. Useful for "read-only" roles such as DELEGATE. */
    public boolean isWrite() {
        return this == CREATE || this == UPDATE || this == PATCH || this == DELETE;
    }

    public boolean isRead() {
        return this == READ || this == VREAD || this == SEARCH || this == HISTORY;
    }

    /**
     * Best-effort mapping from an HTTP method to a coarse {@link FhirAction}. Enforcement points that
     * know the precise operation (e.g. a HAPI hook) should set the action directly instead.
     */
    public static FhirAction fromHttpMethod(String httpMethod) {
        if (httpMethod == null) {
            return UNKNOWN;
        }
        return switch (httpMethod.toUpperCase()) {
            case "GET", "HEAD" -> READ;
            case "POST" -> CREATE;
            case "PUT" -> UPDATE;
            case "PATCH" -> PATCH;
            case "DELETE" -> DELETE;
            default -> UNKNOWN;
        };
    }

    /** Lenient parse of an annotation/string action value; never throws. */
    public static FhirAction fromString(String value) {
        if (value == null || value.isBlank()) {
            return UNKNOWN;
        }
        try {
            return valueOf(value.trim().toUpperCase());
        } catch (IllegalArgumentException ex) {
            return UNKNOWN;
        }
    }
}
