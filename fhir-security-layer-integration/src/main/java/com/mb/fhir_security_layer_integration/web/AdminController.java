package com.mb.fhir_security_layer_integration.web;

import com.mb.fhir_security_layer.annotation.FhirAccess;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;
import java.util.Map;

/**
 * Administrative API for OPERATIONS / ADMIN / SUPER_ADMIN. These endpoints carry no FHIR resource, so
 * the relationship ABAC rules abstain and access is governed purely by RBAC (the {@code ADMIN_ACCESS}
 * permission). A CLINICIAN or DELEGATE token therefore receives {@code 403 Access Denied}.
 */
@RestController
@RequestMapping("/api/admin")
public class AdminController {

    @FhirAccess(roles = {"OPERATIONS", "ADMIN", "SUPER_ADMIN"}, permission = "ADMIN_ACCESS")
    @GetMapping("/users")
    public List<Map<String, String>> listUserMappings() {
        return List.of(
                Map.of("userId", "123", "role", "CLINICIAN", "organization", "hospital-a"),
                Map.of("userId", "456", "role", "DELEGATE", "organization", "hospital-a"));
    }

    @FhirAccess(roles = {"OPERATIONS", "ADMIN"}, permission = "ADMIN_ACCESS")
    @GetMapping("/reports/access-summary")
    public Map<String, Object> accessSummary() {
        return Map.of(
                "totalPatients", 3,
                "tenants", List.of("hospital-a", "hospital-b"),
                "generatedBy", "OPERATIONS");
    }
}
