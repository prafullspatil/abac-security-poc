package com.mb.fhir_security_layer.engine.abac;

import com.mb.fhir_security_layer.model.AuthorizationContext;
import com.mb.fhir_security_layer.model.Decision;
import com.mb.fhir_security_layer.model.FhirResource;
import com.mb.fhir_security_layer.model.StandardRoles;
import com.mb.fhir_security_layer.model.Subject;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

/** Representative ABAC tests: organization match, cross-org denial, assigned-clinician relationship, SpEL. */
class AbacEngineTest {

    private final AbacEngine engine = new AbacEngine(List.of(
            new SameOrganizationRule(), new AssignedClinicianRule()));

    @Test
    void sameOrganizationAssignedClinicianIsPermitted() {
        Decision decision = engine.evaluate(context(
                Subject.builder().userId("123").role(StandardRoles.CLINICIAN).organization("hospital-a").build(),
                FhirResource.builder().type("Patient").id("100")
                        .organization("hospital-a").assignedClinician("123").build()));

        assertThat(decision.isPermitted()).isTrue();
    }

    @Test
    void crossOrganizationIsDenied() {
        Decision decision = engine.evaluate(context(
                Subject.builder().userId("123").role(StandardRoles.CLINICIAN).organization("hospital-a").build(),
                FhirResource.builder().type("Patient").id("200")
                        .organization("hospital-b").assignedClinician("123").build()));

        assertThat(decision.isDenied()).isTrue();
    }

    @Test
    void clinicianNotAssignedToPatientIsDenied() {
        Decision decision = engine.evaluate(context(
                Subject.builder().userId("123").role(StandardRoles.CLINICIAN).organization("hospital-a").build(),
                FhirResource.builder().type("Patient").id("100")
                        .organization("hospital-a").assignedClinician("999").build()));

        assertThat(decision.isDenied()).isTrue();
    }

    @Test
    void declarativeSpelRuleEvaluatesAgainstAttributes() {
        SpelAbacRule sameState = new SpelAbacRule(
                "same-state",
                "subject.state == resource.attributes['state']",
                RuleEffect.REQUIRE, java.util.Set.of(), java.util.Set.of(), 0);
        AbacEngine spelEngine = new AbacEngine(List.of(sameState));

        Decision permit = spelEngine.evaluate(context(
                Subject.builder().userId("s1").state("CA").build(),
                FhirResource.builder().type("Patient").id("1").attribute("state", "CA").build()));
        Decision deny = spelEngine.evaluate(context(
                Subject.builder().userId("s1").state("CA").build(),
                FhirResource.builder().type("Patient").id("1").attribute("state", "NY").build()));

        assertThat(permit.isPermitted()).isTrue();
        assertThat(deny.isDenied()).isTrue();
    }

    private AuthorizationContext context(Subject subject, FhirResource resource) {
        return AuthorizationContext.builder().subject(subject).resource(resource).build();
    }
}
