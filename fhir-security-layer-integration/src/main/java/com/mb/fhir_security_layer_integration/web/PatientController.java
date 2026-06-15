package com.mb.fhir_security_layer_integration.web;

import com.mb.fhir_security_layer.annotation.FhirAccess;
import com.mb.fhir_security_layer.annotation.FhirResourceId;
import com.mb.fhir_security_layer.context.AuthorizationDecisionHolder;
import com.mb.fhir_security_layer.model.Obligation;
import com.mb.fhir_security_layer.model.StandardRoles;
import com.mb.fhir_security_layer.model.Subject;
import com.mb.fhir_security_layer.spi.SubjectResolver;
import com.mb.fhir_security_layer_integration.domain.PatientRecord;
import com.mb.fhir_security_layer_integration.dto.PatientView;
import com.mb.fhir_security_layer_integration.service.PatientService;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Patient API guarded by {@code @FhirAccess}. The framework authorizes each call (RBAC + ABAC +
 * custom rules) before the method body runs; denials are rendered as {@code 403 Access Denied}.
 *
 * <p>{@code GET /api/patients/{id}} is the headline demo: it permits both CLINICIAN (full data) and
 * DELEGATE (limited data) by requiring <em>either</em> {@code PATIENT_READ} or {@code PATIENT_READ_LIMITED};
 * the response shape is then chosen from the {@code LIMITED_VIEW} obligation the engine attached.
 */
@RestController
@RequestMapping("/api/patients")
public class PatientController {

    private static final Set<String> CROSS_TENANT_ROLES =
            Set.of(StandardRoles.ADMIN, StandardRoles.SUPER_ADMIN, StandardRoles.OPERATIONS);

    private final PatientService patientService;
    private final SubjectResolver subjectResolver;

    public PatientController(PatientService patientService, SubjectResolver subjectResolver) {
        this.patientService = patientService;
        this.subjectResolver = subjectResolver;
    }

    @FhirAccess(resource = "Patient", action = "READ",
            permissions = {"PATIENT_READ", "PATIENT_READ_LIMITED"})
    @GetMapping("/{id}")
    public PatientView getPatient(@FhirResourceId @PathVariable String id) {
        PatientRecord record = patientService.require(id);
        boolean limited = AuthorizationDecisionHolder.hasObligation(Obligation.LIMITED_VIEW);
        return limited ? PatientView.limited(record) : PatientView.full(record);
    }

    @FhirAccess(resource = "Patient", action = "SEARCH",
            permissions = {"PATIENT_READ", "PATIENT_READ_LIMITED"})
    @GetMapping
    public List<PatientView> searchPatients(@RequestParam(required = false) String family) {
        boolean limited = AuthorizationDecisionHolder.hasObligation(Obligation.LIMITED_VIEW);
        Subject subject = subjectResolver.resolve(SecurityContextHolder.getContext().getAuthentication())
                .orElse(null);

        // RBAC authorizes the search operation; collection results must additionally be scoped to the
        // caller's tenant (row-level security) for non-cross-tenant roles. Single-resource reads are
        // already isolated by the SameOrganizationRule.
        boolean crossTenant = subject != null && subject.hasAnyRole(CROSS_TENANT_ROLES);
        String org = subject == null ? null : subject.getOrganization();

        return patientService.search(family).stream()
                .filter(r -> crossTenant || org == null || org.equalsIgnoreCase(r.organization()))
                .map(r -> limited ? PatientView.limited(r) : PatientView.full(r))
                .toList();
    }

    @FhirAccess(roles = {"CLINICIAN", "ADMIN"}, resource = "Patient", action = "UPDATE",
            permission = "PATIENT_UPDATE")
    @PutMapping("/{id}")
    public PatientView updatePatient(@FhirResourceId @PathVariable String id,
                                     @RequestBody(required = false) Map<String, Object> body) {
        // In-memory demo: authorization is the point; we simply return the (unchanged) record as full view.
        return PatientView.full(patientService.require(id));
    }

    @FhirAccess(roles = {"ADMIN", "SUPER_ADMIN"}, resource = "Patient", action = "DELETE",
            permission = "PATIENT_DELETE")
    @DeleteMapping("/{id}")
    public ResponseEntity<Void> deletePatient(@FhirResourceId @PathVariable String id) {
        patientService.require(id); // 404 if unknown
        return ResponseEntity.noContent().build();
    }
}
