package com.mb.fhir_security_layer.engine.abac;

import com.mb.fhir_security_layer.model.AuthorizationContext;
import com.mb.fhir_security_layer.model.Decision;
import com.mb.fhir_security_layer.model.FhirResource;
import com.mb.fhir_security_layer.model.StandardRoles;
import com.mb.fhir_security_layer.model.Subject;

/**
 * Built-in relationship rule implementing the canonical clinical-access policy: a CLINICIAN may only
 * access a patient resource that is assigned to them ({@code resource.assignedClinician == subject.userId}).
 *
 * <p>Scoped to subjects holding the CLINICIAN role and to resources that carry an
 * {@code assignedClinician} attribute, so it does not constrain DELEGATE, OPERATIONS, ADMIN, or
 * tenant-agnostic requests. This is the code form of the documented ABAC example
 * "patient.assignedClinician == user.id".
 */
public class AssignedClinicianRule implements AbacRule {

    public static final String NAME = "AssignedClinicianRule";

    @Override
    public boolean supports(AuthorizationContext context) {
        Subject subject = context.getSubject();
        FhirResource resource = context.getResource();
        return subject != null
                && subject.hasRole(StandardRoles.CLINICIAN)
                && resource != null
                && resource.getAssignedClinician() != null
                && resource.getId() != null;
    }

    @Override
    public Decision evaluate(AuthorizationContext context) {
        String assigned = context.getResource().getAssignedClinician();
        String userId = context.getSubject().getUserId();
        if (assigned.equals(userId)) {
            return Decision.permit(NAME, "clinician is the assigned clinician for this patient");
        }
        return Decision.deny(NAME,
                "clinician '" + userId + "' is not the assigned clinician ('" + assigned + "') for this patient");
    }

    @Override
    public String getName() {
        return NAME;
    }

    @Override
    public int getOrder() {
        return 20;
    }
}
