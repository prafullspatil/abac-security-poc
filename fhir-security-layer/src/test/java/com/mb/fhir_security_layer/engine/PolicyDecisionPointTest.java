package com.mb.fhir_security_layer.engine;

import com.mb.fhir_security_layer.audit.NoOpAuditLogger;
import com.mb.fhir_security_layer.engine.abac.AbacEngine;
import com.mb.fhir_security_layer.engine.abac.AssignedClinicianRule;
import com.mb.fhir_security_layer.engine.abac.SameOrganizationRule;
import com.mb.fhir_security_layer.engine.rbac.DefaultPermissionMapper;
import com.mb.fhir_security_layer.engine.rbac.PermissionRegistry;
import com.mb.fhir_security_layer.engine.rbac.RbacEngine;
import com.mb.fhir_security_layer.model.AuthorizationContext;
import com.mb.fhir_security_layer.model.Decision;
import com.mb.fhir_security_layer.model.FhirAction;
import com.mb.fhir_security_layer.model.FhirResource;
import com.mb.fhir_security_layer.model.RequestContext;
import com.mb.fhir_security_layer.model.StandardPermissions;
import com.mb.fhir_security_layer.model.StandardRoles;
import com.mb.fhir_security_layer.model.Subject;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;

/** End-to-end PDP combination tests: RBAC + ABAC, default-deny, and SUPER_ADMIN override. */
class PolicyDecisionPointTest {

    private final PermissionRegistry registry = new PermissionRegistry(Map.of(
            StandardRoles.CLINICIAN, Set.of(StandardPermissions.PATIENT_READ)
    ), Map.of(), null);

    private final PolicyDecisionPoint pdp = new DefaultPolicyDecisionPoint(
            new RbacEngine(registry, new DefaultPermissionMapper()),
            new AbacEngine(List.of(new SameOrganizationRule(), new AssignedClinicianRule())),
            List.of(),
            new NoOpAuditLogger(),
            true,
            PolicyCombiningAlgorithm.DENY_OVERRIDES);

    @Test
    void permitsClinicianForOwnPatientInSameOrg() {
        Decision decision = pdp.decide(context(
                Subject.builder().userId("123").role(StandardRoles.CLINICIAN).organization("hospital-a").build(),
                FhirResource.builder().type("Patient").id("100")
                        .organization("hospital-a").assignedClinician("123").build()));

        assertThat(decision.isPermitted()).isTrue();
    }

    @Test
    void abacDenyOverridesRbacPermit() {
        // RBAC would permit (has PATIENT_READ) but the patient belongs to another org -> deny wins.
        Decision decision = pdp.decide(context(
                Subject.builder().userId("123").role(StandardRoles.CLINICIAN).organization("hospital-a").build(),
                FhirResource.builder().type("Patient").id("200")
                        .organization("hospital-b").assignedClinician("123").build()));

        assertThat(decision.isDenied()).isTrue();
    }

    @Test
    void deniesWhenNoSubject() {
        Decision decision = pdp.decide(context(null,
                FhirResource.builder().type("Patient").id("100").build()));

        assertThat(decision.isDenied()).isTrue();
    }

    @Test
    void superAdminOverrideIsPermitted() {
        Decision decision = pdp.decide(context(
                Subject.builder().userId("root").role(StandardRoles.SUPER_ADMIN).organization("hq").build(),
                FhirResource.builder().type("Patient").id("200")
                        .organization("hospital-b").assignedClinician("999").build()));

        assertThat(decision.isPermitted()).isTrue();
    }

    private AuthorizationContext context(Subject subject, FhirResource resource) {
        return AuthorizationContext.builder()
                .subject(subject)
                .resource(resource)
                .request(RequestContext.builder()
                        .resourceType("Patient").action(FhirAction.READ)
                        .requiredPermissions(Set.of(StandardPermissions.PATIENT_READ))
                        .build())
                .tenantId(subject == null ? null : subject.getOrganization())
                .build();
    }
}
