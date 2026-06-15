package com.mb.fhir_security_layer.engine.abac;

import com.mb.fhir_security_layer.model.AuthorizationContext;
import com.mb.fhir_security_layer.model.Decision;
import com.mb.fhir_security_layer.model.FhirResource;
import com.mb.fhir_security_layer.model.Subject;

/**
 * Built-in tenant-isolation rule: a subject may only access resources owned by the subject's own
 * organization. This is the structural defence against cross-tenant patient access.
 *
 * <p>Applies only when both the subject and the resolved resource carry an {@code organization}
 * attribute (so it never blocks tenant-agnostic operations such as admin endpoints). SUPER_ADMIN is
 * handled earlier by the PDP override and never reaches this rule.
 */
public class SameOrganizationRule implements AbacRule {

    public static final String NAME = "SameOrganizationRule";

    @Override
    public boolean supports(AuthorizationContext context) {
        Subject subject = context.getSubject();
        FhirResource resource = context.getResource();
        return subject != null
                && subject.getOrganization() != null
                && resource != null
                && resource.getOrganization() != null;
    }

    @Override
    public Decision evaluate(AuthorizationContext context) {
        String subjectOrg = context.getSubject().getOrganization();
        String resourceOrg = context.getResource().getOrganization();
        if (subjectOrg.equalsIgnoreCase(resourceOrg)) {
            return Decision.permit(NAME, "subject organization matches resource organization");
        }
        return Decision.deny(NAME,
                "cross-organization access: subject org '" + subjectOrg + "' != resource org '" + resourceOrg + "'");
    }

    @Override
    public String getName() {
        return NAME;
    }

    @Override
    public int getOrder() {
        return 10;
    }
}
