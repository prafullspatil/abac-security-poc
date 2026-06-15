package com.mb.fhir_security_layer.engine.rbac;

import com.mb.fhir_security_layer.model.AuthorizationContext;
import com.mb.fhir_security_layer.model.Decision;
import com.mb.fhir_security_layer.model.FhirAction;
import com.mb.fhir_security_layer.model.Obligation;
import com.mb.fhir_security_layer.model.RequestContext;
import com.mb.fhir_security_layer.model.StandardPermissions;
import com.mb.fhir_security_layer.model.StandardRoles;
import com.mb.fhir_security_layer.model.Subject;
import org.junit.jupiter.api.Test;

import java.util.Map;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;

/** Representative RBAC tests: success, failure, and the limited-view obligation. */
class RbacEngineTest {

    private final PermissionRegistry registry = new PermissionRegistry(Map.of(
            StandardRoles.CLINICIAN, Set.of(StandardPermissions.PATIENT_READ, StandardPermissions.PATIENT_UPDATE),
            StandardRoles.DELEGATE, Set.of(StandardPermissions.PATIENT_READ_LIMITED)
    ), Map.of(), null);

    private final RbacEngine engine = new RbacEngine(registry, new DefaultPermissionMapper());

    @Test
    void clinicianWithRequiredPermissionIsPermitted() {
        Decision decision = engine.evaluate(context(
                Subject.builder().userId("c1").role(StandardRoles.CLINICIAN).build(),
                Set.of(StandardPermissions.PATIENT_READ)));

        assertThat(decision.isPermitted()).isTrue();
    }

    @Test
    void delegateLackingPermissionIsDenied() {
        Decision decision = engine.evaluate(context(
                Subject.builder().userId("d1").role(StandardRoles.DELEGATE).build(),
                Set.of(StandardPermissions.PATIENT_UPDATE)));

        assertThat(decision.isDenied()).isTrue();
    }

    @Test
    void limitedPermissionAttachesLimitedViewObligation() {
        Set<String> anyOf = Set.of(StandardPermissions.PATIENT_READ, StandardPermissions.PATIENT_READ_LIMITED);

        Decision clinician = engine.evaluate(context(
                Subject.builder().userId("c1").role(StandardRoles.CLINICIAN).build(), anyOf));
        Decision delegate = engine.evaluate(context(
                Subject.builder().userId("d1").role(StandardRoles.DELEGATE).build(), anyOf));

        assertThat(clinician.isPermitted()).isTrue();
        assertThat(clinician.hasObligation(Obligation.LIMITED_VIEW)).isFalse(); // full read
        assertThat(delegate.isPermitted()).isTrue();
        assertThat(delegate.hasObligation(Obligation.LIMITED_VIEW)).isTrue();   // limited read
    }

    private AuthorizationContext context(Subject subject, Set<String> requiredPermissions) {
        return AuthorizationContext.builder()
                .subject(subject)
                .request(RequestContext.builder()
                        .resourceType("Patient")
                        .action(FhirAction.READ)
                        .requiredPermissions(requiredPermissions)
                        .build())
                .build();
    }
}
