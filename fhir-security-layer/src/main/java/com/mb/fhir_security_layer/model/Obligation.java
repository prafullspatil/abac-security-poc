package com.mb.fhir_security_layer.model;

import java.util.Objects;

/**
 * An action the enforcement point MUST carry out when honouring a {@link Decision} (XACML "obligation").
 *
 * <p>Obligations let the authorization layer return more than a yes/no answer. The canonical example
 * in this framework is field-level minimisation: a DELEGATE may be permitted to read a Patient, but
 * with a {@code LIMITED_VIEW} obligation instructing the caller to redact sensitive elements.
 *
 * @param type  obligation identifier (see constants); never {@code null}
 * @param value optional parameter for the obligation (e.g. a view name or comma-separated field list)
 */
public record Obligation(String type, String value) {

    /** Return a minimised/limited representation of the resource (e.g. hide SSN, diagnosis). */
    public static final String LIMITED_VIEW = "LIMITED_VIEW";

    /** Mask specific fields; {@code value} carries the comma-separated field names. */
    public static final String MASK_FIELDS = "MASK_FIELDS";

    /** Emit an elevated audit/alert record because access was unusual but allowed. */
    public static final String ALERT = "ALERT";

    public Obligation {
        Objects.requireNonNull(type, "obligation type must not be null");
    }

    public static Obligation of(String type) {
        return new Obligation(type, null);
    }

    public static Obligation of(String type, String value) {
        return new Obligation(type, value);
    }
}
