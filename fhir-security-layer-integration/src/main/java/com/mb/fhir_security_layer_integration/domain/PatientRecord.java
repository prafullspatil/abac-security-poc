package com.mb.fhir_security_layer_integration.domain;

/**
 * A demo patient record. {@code organization} and {@code assignedClinician} are the attributes the
 * ABAC rules reason over (tenant isolation + clinical relationship); {@code ssn}, {@code diagnosis}
 * and {@code phone} are the sensitive fields redacted from the DELEGATE (LIMITED_VIEW) projection.
 */
public record PatientRecord(
        String id,
        String family,
        String given,
        String birthDate,
        String gender,
        String organization,
        String assignedClinician,
        String ssn,
        String diagnosis,
        String phone) {

    public String fullName() {
        return given + " " + family;
    }
}
