package com.mb.fhir_security_layer.security;

import com.mb.fhir_security_layer.model.AuthorizationContext;
import com.mb.fhir_security_layer.model.FhirResource;
import com.mb.fhir_security_layer.spi.FhirResourceResolver;

import java.util.Optional;

/**
 * Fallback {@link FhirResourceResolver} used when an application has not provided one. It resolves no
 * attributes, which means relationship-based ABAC rules (organization match, assigned clinician)
 * remain NOT_APPLICABLE until the application contributes a real resolver.
 *
 * <p>Backed off automatically via {@code @ConditionalOnMissingBean}: declaring your own
 * {@code FhirResourceResolver} {@code @Component} replaces this no-op.
 */
public class NoOpFhirResourceResolver implements FhirResourceResolver {

    @Override
    public Optional<FhirResource> resolve(String resourceType, String resourceId, AuthorizationContext partialContext) {
        return Optional.empty();
    }
}
