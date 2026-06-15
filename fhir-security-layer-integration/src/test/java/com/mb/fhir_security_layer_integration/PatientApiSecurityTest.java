package com.mb.fhir_security_layer_integration;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.web.servlet.MockMvc;

import java.util.List;

import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.jwt;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * Representative end-to-end authorization tests through the real {@code @FhirAccess} aspect,
 * SecurityFilterChain, RBAC engine, ABAC rules, and 403/401 rendering. Tokens are simulated with the
 * {@code jwt()} request post-processor (no signing needed in tests).
 */
@SpringBootTest
@AutoConfigureMockMvc
class PatientApiSecurityTest {

    @Autowired
    private MockMvc mockMvc;

    @Test
    void clinicianReceivesFullPatient() throws Exception {
        mockMvc.perform(get("/api/patients/100").with(jwt().jwt(j -> j
                        .subject("123").claim("roles", List.of("CLINICIAN")).claim("organization", "hospital-a"))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.view").value("FULL"))
                .andExpect(jsonPath("$.ssn").value("111-22-3333"));
    }

    @Test
    void delegateReceivesLimitedPatient() throws Exception {
        mockMvc.perform(get("/api/patients/100").with(jwt().jwt(j -> j
                        .subject("456").claim("roles", List.of("DELEGATE")).claim("organization", "hospital-a"))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.view").value("LIMITED"))
                .andExpect(jsonPath("$.ssn").doesNotExist());
    }

    @Test
    void operationsForbiddenOnPatientRead() throws Exception {
        mockMvc.perform(get("/api/patients/100").with(jwt().jwt(j -> j
                        .subject("777").claim("roles", List.of("OPERATIONS")).claim("organization", "hospital-a"))))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.status").value(403))
                .andExpect(jsonPath("$.message").value("Access Denied"));
    }

    @Test
    void clinicianForbiddenForPatientInAnotherOrganization() throws Exception {
        // ABAC (SameOrganizationRule) denies even though RBAC would permit PATIENT_READ.
        mockMvc.perform(get("/api/patients/200").with(jwt().jwt(j -> j
                        .subject("123").claim("roles", List.of("CLINICIAN")).claim("organization", "hospital-a"))))
                .andExpect(status().isForbidden());
    }

    @Test
    void operationsCanReachAdminApi() throws Exception {
        mockMvc.perform(get("/api/admin/users").with(jwt().jwt(j -> j
                        .subject("777").claim("roles", List.of("OPERATIONS")).claim("organization", "hospital-a"))))
                .andExpect(status().isOk());
    }

    @Test
    void unauthenticatedRequestIsUnauthorized() throws Exception {
        mockMvc.perform(get("/api/patients/100")).andExpect(status().isUnauthorized());
    }
}
