package com.mb.fhir_security_layer_integration.security;

import com.mb.fhir_security_layer.model.AuthorizationContext;
import com.mb.fhir_security_layer.model.FhirResource;
import com.mb.fhir_security_layer.spi.FhirResourceResolver;
import com.mb.fhir_security_layer_integration.repository.InMemoryPatientRepository;
import org.springframework.stereotype.Component;

import java.util.Optional;

/**
 * Application-provided {@link FhirResourceResolver} (a PIP). Because it is a {@code @Component}, the
 * starter auto-discovers it and it replaces the framework's no-op default ({@code @ConditionalOnMissingBean}).
 *
 * <p>It loads the {@code organization} and {@code assignedClinician} attributes for a Patient so the
 * built-in ABAC rules (tenant isolation, assigned-clinician) can evaluate. A real deployment would
 * read these from an EMPI / patient index / the FHIR server instead of an in-memory map.
 */
@Component
public class SamplePatientResourceResolver implements FhirResourceResolver {

    private final InMemoryPatientRepository repository;

    public SamplePatientResourceResolver(InMemoryPatientRepository repository) {
        this.repository = repository;
    }

    @Override
    public boolean supports(String resourceType) {
        return "Patient".equalsIgnoreCase(resourceType);
    }

    @Override
    public Optional<FhirResource> resolve(String resourceType, String resourceId, AuthorizationContext partialContext) {
        if (!"Patient".equalsIgnoreCase(resourceType) || resourceId == null) {
            return Optional.empty();
        }
        return repository.findById(resourceId).map(record -> FhirResource.builder()
                .type("Patient")
                .id(resourceId)
                .organization(record.organization())
                .assignedClinician(record.assignedClinician())
                .build());
    }
}
