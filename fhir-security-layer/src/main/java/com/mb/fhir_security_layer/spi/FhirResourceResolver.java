package com.mb.fhir_security_layer.spi;

import com.mb.fhir_security_layer.model.AuthorizationContext;
import com.mb.fhir_security_layer.model.FhirResource;

import java.util.Optional;

/**
 * Policy Information Point (PIP) that loads the attributes of a FHIR resource needed for ABAC
 * decisions — typically the owning organization, the assigned clinician, facility, region, or
 * classification level.
 *
 * <p>At interception time the enforcement point usually knows only the resource <em>type</em> and
 * <em>id</em>. Relationship-based rules (e.g. "a clinician may only read their assigned patients")
 * require the resource's attributes, so the framework calls this resolver to enrich the
 * {@link FhirResource} before evaluating ABAC.
 *
 * <p>Consuming applications provide an implementation that reads from their patient-index, EMPI, the
 * FHIR server itself, or a local mapping table. The framework ships a no-op default (returns
 * {@link Optional#empty()}); supplying your own {@code @Component} overrides it automatically.
 */
public interface FhirResourceResolver {

    /**
     * Resolve attributes for the given resource reference.
     *
     * @param resourceType   FHIR resource type (e.g. {@code "Patient"}); may be {@code null} for searches
     * @param resourceId     resource id; may be {@code null} when not targeting a specific instance
     * @param partialContext the context built so far (subject, request, tenant) — useful for scoping lookups
     * @return the resolved resource with attributes populated, or empty if it cannot/should not be resolved
     */
    Optional<FhirResource> resolve(String resourceType, String resourceId, AuthorizationContext partialContext);

    /** Whether this resolver handles the given resource type. Default: all types. */
    default boolean supports(String resourceType) {
        return true;
    }
}
