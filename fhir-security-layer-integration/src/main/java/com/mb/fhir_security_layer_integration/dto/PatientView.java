package com.mb.fhir_security_layer_integration.dto;

import com.mb.fhir_security_layer_integration.domain.PatientRecord;

/**
 * API projection of a patient. Two factory methods implement the obligation-driven response shaping:
 * {@link #full(PatientRecord)} returns all fields (CLINICIAN), while {@link #limited(PatientRecord)}
 * redacts SSN/diagnosis/phone (DELEGATE, honouring the {@code LIMITED_VIEW} obligation).
 */
public record PatientView(
        String id,
        String name,
        String birthDate,
        String gender,
        String organization,
        String assignedClinician,
        String ssn,
        String diagnosis,
        String phone,
        String view) {

    public static PatientView full(PatientRecord r) {
        return new PatientView(r.id(), r.fullName(), r.birthDate(), r.gender(), r.organization(),
                r.assignedClinician(), r.ssn(), r.diagnosis(), r.phone(), "FULL");
    }

    public static PatientView limited(PatientRecord r) {
        // Minimum-necessary projection: identity + demographics only, sensitive fields withheld.
        return new PatientView(r.id(), r.fullName(), r.birthDate(), r.gender(), r.organization(),
                null, null, null, null, "LIMITED");
    }
}
